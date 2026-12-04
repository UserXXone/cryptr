package cli

import (
	"errors"
	"io"
)

// runUmount explains how to unmount on Windows: the mount runs in the
// console where "cryptr mount" was started, and Ctrl-C there unmounts.
func runUmount(args []string, stderr io.Writer) error {
	return errors.New(`on Windows, unmount by pressing Ctrl-C in the window where "cryptr mount" runs (or by stopping its service)`)
}
