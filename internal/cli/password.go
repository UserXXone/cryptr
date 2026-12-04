package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

var errNoPassword = errors.New("no password: use --password-file, CRYPTR_PASSWORD or run in a terminal")

// readPassword resolves the password from, in order: a password file, the
// CRYPTR_PASSWORD environment variable, or an interactive prompt on stdin.
// With confirm set, the interactive prompt is asked twice.
func readPassword(file string, stdin io.Reader, stderr io.Writer, confirm bool) ([]byte, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("reading password file: %w", err)
		}
		switch {
		case bytes.HasSuffix(b, []byte("\r\n")):
			b = b[:len(b)-2]
		case bytes.HasSuffix(b, []byte("\n")):
			b = b[:len(b)-1]
		}
		return nonEmpty(b)
	}
	if v := os.Getenv("CRYPTR_PASSWORD"); v != "" {
		return []byte(v), nil
	}
	f, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, errNoPassword
	}
	fmt.Fprint(stderr, "Password: ")
	p1, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return nil, fmt.Errorf("reading password: %w", err)
	}
	if _, err := nonEmpty(p1); err != nil {
		return nil, err
	}
	if confirm {
		fmt.Fprint(stderr, "Repeat password: ")
		p2, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, fmt.Errorf("reading password: %w", err)
		}
		if !bytes.Equal(p1, p2) {
			return nil, errors.New("passwords do not match")
		}
	}
	return p1, nil
}

func nonEmpty(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("password must not be empty")
	}
	return b, nil
}
