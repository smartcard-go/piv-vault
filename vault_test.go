package pivvault_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/smartcard-go/piv"
	pivvault "github.com/smartcard-go/piv-vault"
	"github.com/smartcard-go/piv/pivtest"
)

func pinOpt(pin string) piv.Option {
	return piv.WithPIN(func(_ context.Context, _ piv.Reference) ([]byte, error) {
		return []byte(pin), nil
	})
}

func TestSealOpen_MultiRecipientECC(t *testing.T) {
	ctx := context.Background()
	card1 := pivtest.NewCard()
	card1.SetPIN("123456", 3)
	_, cert1 := card1.GenerateKey(piv.SlotKeyManagement, piv.ECCP256)

	card2 := pivtest.NewCard()
	card2.SetPIN("654321", 3)
	_, cert2 := card2.GenerateKey(piv.SlotKeyManagement, piv.ECCP256)

	secret := []byte("super-secret-ansible-vault-passphrase")
	sealed, err := pivvault.Seal(secret, []*x509.Certificate{cert1, cert2})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !bytes.Contains(sealed, []byte("BEGIN PIV VAULT")) {
		t.Fatalf("missing PEM header: %s", sealed)
	}

	got1, err := pivvault.Open(ctx, card1, piv.SlotKeyManagement, sealed, pinOpt("123456"))
	if err != nil || !bytes.Equal(got1, secret) {
		t.Fatalf("Open card1: got %q err %v", got1, err)
	}

	// Auto-detect slot on backup card.
	got2, err := pivvault.Open(ctx, card2, 0, sealed, pinOpt("654321"))
	if err != nil || !bytes.Equal(got2, secret) {
		t.Fatalf("Open card2: got %q err %v", got2, err)
	}

	// Wrong PIN must fail after card reset (PIN security status cleared).
	card1.Reset()
	if _, err := pivvault.Open(ctx, card1, piv.SlotKeyManagement, sealed, pinOpt("000000")); err == nil {
		t.Fatal("expected error with wrong PIN")
	}

	// Tampered ciphertext must fail (AES-256-GCM auth tag).
	tampered := bytes.Clone(sealed)
	mid := len(tampered) / 2
	if tampered[mid] == 'A' {
		tampered[mid] = 'B'
	} else {
		tampered[mid] = 'A'
	}
	if _, err := pivvault.Open(ctx, card2, piv.SlotKeyManagement, tampered, pinOpt("654321")); err == nil {
		t.Fatal("expected error with tampered vault")
	}
}

func TestParseEnv(t *testing.T) {
	input := `
# comment
FOO=bar
export BAZ="hello world"
SINGLE='quoted'
EMPTY=
`
	vars, err := pivvault.ParseEnv(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseEnv: %v", err)
	}
	if len(vars) != 4 || vars[0].Key != "FOO" || vars[1].Value != "hello world" || vars[2].Value != "quoted" || vars[3].Value != "" {
		t.Fatalf("unexpected vars: %+v", vars)
	}
}
