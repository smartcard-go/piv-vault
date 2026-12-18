// Package pivvault seals and opens secrets (such as Ansible Vault passwords or
// .env files) using RFC 5083 CMS AuthEnvelopedData (AES-256-GCM) encrypted to
// one or more PIV key-management certificates (slot 9D or retired slots 82-95).
package pivvault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/piv"
)

const pemType = "PIV VAULT"

// ecdhAdapter bridges *piv.Decrypter to cms.KeyAgreement.
type ecdhAdapter struct {
	ctx context.Context
	dec *piv.Decrypter
}

func (a ecdhAdapter) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return a.dec.ECDH(a.ctx, remote)
}

// Seal encrypts plaintext to recipients using CMS AES-256-GCM and wraps it in PEM.
func Seal(plaintext []byte, recipients []*x509.Certificate) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("piv-vault: at least one recipient certificate is required")
	}
	der, err := cms.Encrypt(plaintext, recipients, cms.EncryptOptions{
		Cipher: cms.AES256GCM,
	})
	if err != nil {
		return nil, fmt.Errorf("piv-vault: encrypt: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemType,
		Bytes: der,
	}), nil
}

// Open decrypts a PEM- or DER-encoded vault using the PIV card's slot (or all
// key-management slots if slot == 0).
func Open[T piv.Transmitter](ctx context.Context, transport piv.Transport[T], slot piv.Slot, vaultData []byte, opts ...piv.Option) ([]byte, error) {
	env, err := Parse(vaultData)
	if err != nil {
		return nil, err
	}

	var slots []piv.Slot
	if slot != 0 {
		slots = []piv.Slot{slot}
	} else {
		for s := range piv.KeyEstablishmentSlots() {
			slots = append(slots, s)
		}
	}

	var lastErr error
	for _, s := range slots {
		cert, err := piv.Do(ctx, transport, func(c *piv.Card) (*x509.Certificate, error) {
			return c.Certificate(ctx, s)
		})
		if err != nil {
			if slot != 0 {
				return nil, fmt.Errorf("piv-vault: read cert in slot %s: %w", s, err)
			}
			continue
		}
		dec, err := piv.NewDecrypter(ctx, transport, s, cert.PublicKey, opts...)
		if err != nil {
			lastErr = err
			continue
		}
		var key any = dec
		if _, isEC := cert.PublicKey.(*ecdsa.PublicKey); isEC {
			key = ecdhAdapter{ctx: ctx, dec: dec}
		} else if _, isECDH := cert.PublicKey.(*ecdh.PublicKey); isECDH {
			key = ecdhAdapter{ctx: ctx, dec: dec}
		}
		plain, err := env.Decrypt(cert, key)
		if err != nil {
			for _, r := range env.Recipients {
				if p, rerr := env.DecryptRecipient(r, key); rerr == nil {
					plain, err = p, nil
					break
				}
			}
		}
		_ = dec.Close()
		if err == nil {
			return plain, nil
		}
		lastErr = err
		if slot != 0 {
			break
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("piv-vault: decrypt failed: %w", lastErr)
	}
	return nil, errors.New("piv-vault: no matching key-management slot found on card")
}

// Parse decodes a PEM- or DER-encoded vault into a cms.EnvelopedData.
func Parse(data []byte) (*cms.EnvelopedData, error) {
	der := bytes.TrimSpace(data)
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	}
	env, err := cms.ParseEnveloped(der)
	if err != nil {
		return nil, fmt.Errorf("piv-vault: parse vault: %w", err)
	}
	return env, nil
}

// GeneratePassword returns a random 32-byte base64url-encoded secret suitable
// for Ansible Vault.
func GeneratePassword() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	defer clear(buf)
	out := make([]byte, base64.RawURLEncoding.EncodedLen(len(buf)))
	base64.RawURLEncoding.Encode(out, buf)
	return out, nil
}

// LoadCerts loads one or more PEM- or DER-encoded X.509 certificates from path.
func LoadCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("piv-vault: parse %s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		parsed, err := x509.ParseCertificates(data)
		if err != nil {
			return nil, fmt.Errorf("piv-vault: parse %s: %w", path, err)
		}
		certs = parsed
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("piv-vault: no certificates in %s", path)
	}
	return certs, nil
}

// EnvVar is a parsed KEY=VALUE entry from a .env file.
type EnvVar struct {
	Key   string
	Value string
}

// ParseEnv parses a .env file (ignoring blank lines and # comments, stripping
// optional leading "export " and matching single/double quotes).
func ParseEnv(r io.Reader) ([]EnvVar, error) {
	var out []EnvVar
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("piv-vault: invalid env line %d: missing '='", lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out = append(out, EnvVar{Key: k, Value: v})
	}
	return out, sc.Err()
}
