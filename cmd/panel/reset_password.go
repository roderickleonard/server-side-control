package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/kaganyegin/server-side-control/internal/auth"
	"github.com/kaganyegin/server-side-control/internal/config"
	"github.com/kaganyegin/server-side-control/internal/domain"
	"github.com/kaganyegin/server-side-control/internal/store"
)

const resetAdminPasswordCommand = "reset-admin-password"

// adminPasswordStore is the part of the store the reset needs.
type adminPasswordStore interface {
	SetPanelUserPasswordHash(ctx context.Context, username string, hash string) error
	DisablePanelUserTOTP(ctx context.Context, username string) error
	CreateAuditLog(ctx context.Context, entry domain.AuditLog) error
}

// passwordPrompt reads one secret. It hides the input on a terminal and
// otherwise reads a line from the reader, so the command also works when the
// password is piped in.
type passwordPrompt func(label string) (string, error)

// runResetAdminPassword is the reset-admin-password subcommand: it sets a new
// panel admin password without knowing the old one. Reading panel.env and the
// database needs root, so only someone with sudo on the server can run it.
func runResetAdminPassword(cfg config.Config, args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet(resetAdminPasswordCommand, flag.ContinueOnError)
	flags.SetOutput(stderr)
	disable2FA := flags.Bool("disable-2fa", false, "also turn off two-step verification for the admin account")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(cfg.DatabaseDSN) == "" {
		fmt.Fprintln(stderr, "PANEL_DATABASE_DSN is not set. Run this as root on the panel server, for example: sudo server-side-control "+resetAdminPasswordCommand)
		return 1
	}

	prompt := terminalPasswordPrompt(os.Stdin, stderr)
	password, err := readNewAdminPassword(prompt)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	dataStore, err := store.Open(cfg.DatabaseDSN)
	if err != nil {
		fmt.Fprintln(stderr, "open database:", err)
		return 1
	}
	defer dataStore.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := dataStore.Migrate(ctx); err != nil {
		fmt.Fprintln(stderr, "run migrations:", err)
		return 1
	}

	if err := resetAdminPassword(ctx, dataStore, cfg.BootstrapUser, password, *disable2FA); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "Password for panel admin %q changed. The password in panel.env no longer works.\n", cfg.BootstrapUser)
	if *disable2FA {
		fmt.Fprintln(stdout, "Two-step verification is off for this account; turn it on again in Settings.")
	}
	return 0
}

// readNewAdminPassword asks for the new password twice and checks it.
func readNewAdminPassword(prompt passwordPrompt) (string, error) {
	password, err := prompt("New admin password: ")
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	if err := auth.ValidatePanelPassword(password); err != nil {
		return "", errors.New("password is too weak: use 12-72 characters with letters and numbers or symbols")
	}
	confirm, err := prompt("Repeat new password: ")
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	if confirm != password {
		return "", errors.New("the passwords do not match")
	}
	return password, nil
}

// resetAdminPassword stores the new password hash and records the change in
// the audit log.
func resetAdminPassword(ctx context.Context, dataStore adminPasswordStore, username string, password string, disable2FA bool) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("PANEL_BOOTSTRAP_USER is empty")
	}
	if err := auth.ValidatePanelPassword(password); err != nil {
		return errors.New("password is too weak: use 12-72 characters with letters and numbers or symbols")
	}
	hash, err := auth.HashPanelPassword(password)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	if err := dataStore.SetPanelUserPasswordHash(ctx, username, hash); err != nil {
		return err
	}
	if disable2FA {
		if err := dataStore.DisablePanelUserTOTP(ctx, username); err != nil {
			return fmt.Errorf("password changed, but two-step verification could not be turned off: %w", err)
		}
	}
	metadata := fmt.Sprintf(`{"source":"cli","disable_2fa":%t}`, disable2FA)
	// The password is already saved; a missing audit row must not undo that.
	_ = dataStore.CreateAuditLog(ctx, domain.AuditLog{
		Actor:    "root",
		Action:   "panel.password.reset",
		Target:   username,
		Outcome:  "success",
		Metadata: metadata,
	})
	return nil
}

func terminalPasswordPrompt(in *os.File, out io.Writer) passwordPrompt {
	if term.IsTerminal(int(in.Fd())) {
		return func(label string) (string, error) {
			fmt.Fprint(out, label)
			value, err := term.ReadPassword(int(in.Fd()))
			fmt.Fprintln(out)
			return string(value), err
		}
	}
	return linePasswordPrompt(bufio.NewReader(in))
}

func linePasswordPrompt(reader *bufio.Reader) passwordPrompt {
	return func(string) (string, error) {
		line, err := reader.ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
}
