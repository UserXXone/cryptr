//go:build unix

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func runUmount(args []string, stderr io.Writer) error {
	fs := newFlagSet("umount", stderr)
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("umount: expected exactly one MOUNTPOINT")
	}
	mnt := fs.Arg(0)
	for _, bin := range []string{"fusermount3", "fusermount"} {
		path, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, "-u", mnt)
		cmd.Stdout, cmd.Stderr = stderr, stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s -u %s: %v", bin, mnt, err)
		}
		return nil
	}
	// Without fusermount, root can still unmount with the system call.
	if os.Geteuid() == 0 {
		if err := unix.Unmount(mnt, 0); err != nil {
			return fmt.Errorf("unmount %s: %w", mnt, err)
		}
		return nil
	}
	return errors.New("cannot unmount: neither fusermount3 nor fusermount is installed (as root, cryptr unmounts without them)")
}
