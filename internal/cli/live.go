package cli

// Live mode commands: init, mount and umount.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/livefs"
)

// signalNotify is signal.Notify; tests replace it to deliver signals
// without signalling the test process.
var signalNotify = signal.Notify

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("init", stderr)
	key := fs.String("k", "", "key file (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	strength := fs.String("strength", "fast", "custom layer strength: fast, medium or ultra")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *key == "" {
		return usagef("init: -k is required")
	}
	if fs.NArg() != 1 {
		return usagef("init: expected exactly one DIR")
	}
	st, err := custom.ParseStrength(*strength)
	if err != nil {
		return usagef("init: %v", err)
	}
	dir := fs.Arg(0)
	// Refuse a non-empty directory before asking for the password.
	if err := checkEmptyOrMissing(dir); err != nil {
		return err
	}
	master, err := loadMaster(*key, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	if err := livefs.Init(dir, master, st); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "initialized encrypted folder %s (strength %s)\n", dir, st)
	return nil
}

// checkEmptyOrMissing fails unless dir is missing or an empty directory.
func checkEmptyOrMissing(dir string) error {
	d, err := os.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(1)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	return nil
}

func runMount(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("mount", stderr)
	key := fs.String("k", "", "key file (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	allowOther := fs.Bool("allow-other", false, "let other users, root included, use the mount (non-root: needs user_allow_other in /etc/fuse.conf)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *key == "" {
		return usagef("mount: -k is required")
	}
	if fs.NArg() != 2 {
		return usagef("mount: expected DIR and MOUNTPOINT")
	}
	dir, mnt := fs.Arg(0), fs.Arg(1)
	master, err := loadMaster(*key, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	// Catch Ctrl-C, SIGTERM and SIGHUP (terminal closed) before mounting, so
	// that they can never kill us mid-way; each unmounts cleanly.
	sigs := make(chan os.Signal, 1)
	signalNotify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	srv, err := livefs.Mount(dir, mnt, master, livefs.MountOptions{AllowOther: *allowOther, Log: stderr})
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "mounted %s at %s (Ctrl-C to unmount)\n", dir, mnt)
	done := make(chan struct{})
	go func() {
		srv.Wait() // also returns when unmounted from outside
		close(done)
	}()
	for {
		select {
		case <-done:
			fmt.Fprintf(stderr, "unmounted %s\n", mnt)
			return nil
		case <-sigs:
			if err := srv.Unmount(); err != nil {
				fmt.Fprintf(stderr, "cryptr: cannot unmount %s: %s\n", mnt, strings.TrimSpace(err.Error()))
				fmt.Fprintln(stderr, "Close the files in use there, then press Ctrl-C again.")
			}
		}
	}
}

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
	return errors.New("cannot unmount: neither fusermount3 nor fusermount is installed")
}
