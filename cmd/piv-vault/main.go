package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	pivvault "github.com/smartcard-go/piv-vault"
	"github.com/spf13/cobra"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	os.Exit(cobrax.Main(newRootCmd(), os.Args[1:]))
}

func listReaders(ctx context.Context) ([]string, error) {
	rs, err := pcsc.ReadersContext(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out, nil
}

func connectReader(ctx context.Context, selector string) (*pcsc.Conn, error) {
	names, err := listReaders(ctx)
	if err != nil {
		return nil, err
	}
	name, err := cobrax.SelectReader(names, selector)
	if err != nil {
		return nil, err
	}
	return pcsc.Reader(name).Connect(ctx)
}

func parseSlot(s string) (piv.Slot, error) {
	if s == "" || strings.EqualFold(s, "auto") {
		return 0, nil
	}
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(s)); err != nil {
		return 0, err
	}
	return slot, nil
}

func pinPromptOpt() piv.Option {
	return piv.WithPIN(func(_ context.Context, ref piv.Reference) ([]byte, error) {
		if env := os.Getenv("PIV_VAULT_PIN"); env != "" {
			return []byte(env), nil
		}
		return termio.DefaultAskSecret(fmt.Sprintf("Enter PIV %s: ", ref.Name()))
	})
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "piv-vault",
		Short: "Hardware-backed Ansible Vault and .env unlocker using PIV smartcards",
		Long:  "Seal and open secrets with RFC 5083 CMS AES-256-GCM encrypted to PIV key-management certificates (slot 9D or retired slots 82-95).",
	}
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)

	root.AddCommand(
		newReadersCmd(),
		newInitCmd(),
		newSealCmd(),
		newUnlockCmd(),
		newExecCmd(),
		newVersionCmd(),
	)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "piv-vault %s (%s)\n", version, commit)
			return err
		},
	}
}

func newReadersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "List available PC/SC readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			names, err := listReaders(cmd.Context())
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("#", "READER")
			for i, n := range names {
				s.Row(fmt.Sprintf("%d", i), n)
			}
			return s.Flush()
		},
	}
}

func collectRecipients(ctx context.Context, reader, slotStr string, certFiles []string, noCard bool) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, p := range certFiles {
		cs, err := pivvault.LoadCerts(p)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cs...)
	}
	if !noCard {
		slot, err := parseSlot(slotStr)
		if err != nil {
			return nil, err
		}
		if slot == 0 {
			slot = piv.SlotKeyManagement
		}
		conn, err := connectReader(ctx, reader)
		if err != nil {
			return nil, err
		}
		defer func() { _ = conn.Close() }()
		cert, err := piv.Do(ctx, conn, func(c *piv.Card) (*x509.Certificate, error) {
			return c.Certificate(ctx, slot)
		})
		if err != nil {
			return nil, fmt.Errorf("read certificate from slot %s: %w", slot, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func newInitCmd() *cobra.Command {
	var (
		reader    string
		slot      string
		certs     []string
		noCard    bool
		outPath   string
		fromStdin bool
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a random vault password and seal it to your PIV card",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var secret []byte
			var err error
			if fromStdin {
				secret, err = io.ReadAll(cmd.InOrStdin())
				secret = bytes.TrimRight(secret, "\r\n")
			} else {
				secret, err = pivvault.GeneratePassword()
			}
			if err != nil {
				return err
			}
			defer clear(secret)

			recips, err := collectRecipients(cmd.Context(), reader, slot, certs, noCard)
			if err != nil {
				return err
			}
			sealed, err := pivvault.Seal(secret, recips)
			if err != nil {
				return err
			}
			if outPath == "" || outPath == "-" {
				_, err = cmd.OutOrStdout().Write(sealed)
				return err
			}
			return os.WriteFile(outPath, sealed, 0o600)
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().StringVarP(&slot, "slot", "s", "9D", "PIV slot (9D or retired 82-95)")
	cmd.Flags().StringSliceVarP(&certs, "cert", "c", nil, "Additional recipient certificate PEM/DER file(s)")
	cmd.Flags().BoolVar(&noCard, "no-card", false, "Encrypt only to --cert files without reading a card")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Output vault file path (default stdout)")
	cmd.Flags().BoolVar(&fromStdin, "from-stdin", false, "Read password from stdin instead of generating one")
	return cmd
}

func newSealCmd() *cobra.Command {
	var (
		reader  string
		slot    string
		certs   []string
		noCard  bool
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "seal [file]",
		Short: "Encrypt a file (e.g. .env) or stdin to your PIV card",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var plain []byte
			var err error
			if len(args) == 1 && args[0] != "-" {
				plain, err = os.ReadFile(args[0])
			} else {
				plain, err = io.ReadAll(cmd.InOrStdin())
			}
			if err != nil {
				return err
			}
			defer clear(plain)

			recips, err := collectRecipients(cmd.Context(), reader, slot, certs, noCard)
			if err != nil {
				return err
			}
			sealed, err := pivvault.Seal(plain, recips)
			if err != nil {
				return err
			}
			if outPath == "" || outPath == "-" {
				_, err = cmd.OutOrStdout().Write(sealed)
				return err
			}
			return os.WriteFile(outPath, sealed, 0o600)
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().StringVarP(&slot, "slot", "s", "9D", "PIV slot (9D or retired 82-95)")
	cmd.Flags().StringSliceVarP(&certs, "cert", "c", nil, "Additional recipient certificate PEM/DER file(s)")
	cmd.Flags().BoolVar(&noCard, "no-card", false, "Encrypt only to --cert files without reading a card")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Output vault file path (default stdout)")
	return cmd
}

func newUnlockCmd() *cobra.Command {
	var (
		reader  string
		slotStr string
		outPath string
	)
	cmd := &cobra.Command{
		Use:     "unlock <vault-file>",
		Aliases: []string{"open"},
		Short:   "Decrypt a sealed vault file using your PIV card",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			slot, err := parseSlot(slotStr)
			if err != nil {
				return err
			}
			conn, err := connectReader(cmd.Context(), reader)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close() }()

			plain, err := pivvault.Open(cmd.Context(), conn, slot, data, pinPromptOpt())
			if err != nil {
				return err
			}
			defer clear(plain)

			if outPath != "" && outPath != "-" {
				return os.WriteFile(outPath, plain, 0o600)
			}
			_, err = cmd.OutOrStdout().Write(plain)
			return err
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().StringVarP(&slotStr, "slot", "s", "auto", "PIV slot (auto, 9D, or retired 82-95)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Write plaintext to file instead of stdout")
	return cmd
}

func newExecCmd() *cobra.Command {
	var (
		reader  string
		slotStr string
	)
	cmd := &cobra.Command{
		Use:   "exec <env-vault> -- <command> [args...]",
		Short: "Decrypt a sealed .env file into memory and run a command with those variables",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) < 2 {
				return clierr.Usage("usage: piv-vault exec <env-vault> -- <command> [args...]")
			}
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			slot, err := parseSlot(slotStr)
			if err != nil {
				return err
			}
			conn, err := connectReader(cmd.Context(), reader)
			if err != nil {
				return err
			}
			plain, err := pivvault.Open(cmd.Context(), conn, slot, data, pinPromptOpt())
			_ = conn.Close()
			if err != nil {
				return err
			}
			defer clear(plain)

			vars, err := pivvault.ParseEnv(bytes.NewReader(plain))
			if err != nil {
				return err
			}
			child := exec.CommandContext(cmd.Context(), args[1], args[2:]...) //nolint:gosec // user-specified command
			child.Stdin = cmd.InOrStdin()
			child.Stdout = cmd.OutOrStdout()
			child.Stderr = cmd.ErrOrStderr()
			child.Env = os.Environ()
			for _, v := range vars {
				child.Env = append(child.Env, v.Key+"="+v.Value)
			}
			if err := child.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					os.Exit(exitErr.ExitCode())
				}
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().StringVarP(&slotStr, "slot", "s", "auto", "PIV slot (auto, 9D, or retired 82-95)")
	return cmd
}
