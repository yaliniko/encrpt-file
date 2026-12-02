//go:build !windows

package console

import (
	"os"

	"golang.org/x/term"
)

func platformPasswordReader() ([]byte, error) {
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = os.Stdout.WriteString("\n")
	return b, err
}
