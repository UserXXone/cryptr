// Package cli implements the cryptr command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/UserXXone/cryptr/internal/backup"
	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/keys"
)

const usageText = `Usage: cryptr <command> [flags] [paths...]

Commands:
  keygen -o KEYFILE [--argon-memory KiB] [--argon-time N] [--argon-threads N]
        Create a new key file protected by a password.
  seal   -k KEYFILE -o OUTDIR [--strength fast|medium|ultra] [--min-length N]
         [--paranoid] [--remove-original] [--quiet] PATH...
        Encrypt files into text files in OUTDIR.
  open   -k KEYFILE -o OUTDIR [--force] [--quiet] [--keep-going] PATH...
        Decrypt sealed files into OUTDIR.
  init   -k KEYFILE [--strength fast|medium|ultra] DIR
        Make DIR (created if missing, must be empty) an encrypted folder.
  mount  -k KEYFILE [--allow-other] DIR MOUNTPOINT
        Show the decrypted view of DIR at MOUNTPOINT. Runs in the
        foreground until Ctrl-C or "cryptr umount".
  umount MOUNTPOINT
        Unmount a mounted encrypted folder.
  repair -k KEYFILE [--dry-run] [--backup DIR2 | --no-backup] DIR
        Check an unmounted encrypted folder and repair files a crash left
        with a torn end; copies of changed files go to DIR.repair-TIME.
  version
        Show the version.
  help  Show this help.

Flags must come before the paths.
The password is read from --password-file FILE, then the CRYPTR_PASSWORD
environment variable, then an interactive prompt.
`

// Version is the cryptr version. Release builds set it with
// -ldflags "-X github.com/UserXXone/cryptr/internal/cli.Version=1.2.3".
var Version = "0.1.0-dev"

// usageError marks errors that should print usage and exit with status 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

// Run executes cryptr with args (without the program name) and returns the
// process exit code: 0 success, 1 error, 2 usage error.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	var err error
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "cryptr %s\n", Version)
		return 0
	case "keygen":
		err = runKeygen(args[1:], stdin, stdout, stderr)
	case "seal":
		err = runSeal(args[1:], stdin, stdout, stderr)
	case "open":
		err = runOpen(args[1:], stdin, stdout, stderr)
	case "init":
		err = runInit(args[1:], stdin, stdout, stderr)
	case "mount":
		err = runMount(args[1:], stdin, stdout, stderr)
	case "umount":
		err = runUmount(args[1:], stderr)
	case "repair":
		err = runRepair(args[1:], stdin, stdout, stderr)
	default:
		err = usagef("unknown command %q", args[0])
	}
	return report(err, stderr)
}

func report(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ue usageError
	if errors.As(err, &ue) {
		if ue.msg != "" {
			fmt.Fprintf(stderr, "cryptr: %s\n", ue.msg)
		}
		fmt.Fprint(stderr, usageText)
		return 2
	}
	fmt.Fprintf(stderr, "cryptr: %v\n", err)
	return 1
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{} // flag already printed its message
	}
	return nil
}

func runKeygen(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("keygen", stderr)
	out := fs.String("o", "", "key file to create (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	mem := fs.Uint("argon-memory", uint(keys.DefaultParams.MemoryKiB), "Argon2id memory in KiB")
	tm := fs.Uint("argon-time", uint(keys.DefaultParams.Time), "Argon2id iterations")
	thr := fs.Uint("argon-threads", uint(keys.DefaultParams.Threads), "Argon2id parallelism")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return usagef("keygen: -o is required")
	}
	if fs.NArg() != 0 {
		return usagef("keygen: unexpected argument %q", fs.Arg(0))
	}
	if *mem > 1<<32-1 || *tm > 1<<32-1 || *thr > 255 {
		return usagef("keygen: argon parameter out of range")
	}
	p := keys.Params{MemoryKiB: uint32(*mem), Time: uint32(*tm), Threads: uint8(*thr)}

	// Refuse an existing file before asking for a password.
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite", *out)
	}
	pw, err := readPassword(*pwFile, stdin, stderr, true)
	if err != nil {
		return err
	}
	master, err := keys.NewMaster()
	if err != nil {
		return err
	}
	kf, err := keys.WrapMaster(master, pw, p)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(kf); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	fmt.Fprintf(stdout, "key file written to %s\n", *out)
	fmt.Fprintln(stderr, "WARNING: if the key file or its password is lost, your data can never be recovered.")
	fmt.Fprintln(stderr, "Keep a copy of the key file in a safe place, off the server.")
	return nil
}

// interruptContext returns a context that is cancelled by SIGINT, SIGTERM
// or SIGHUP. It is set up after the password prompt, so that Ctrl-C at the
// prompt still ends the program at once.
func interruptContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

// interrupted turns err into a plain "interrupted" error if ctx was
// cancelled by a signal: the file being written was removed, and the n files
// done before it are complete.
func interrupted(ctx context.Context, err error, n int, done string) error {
	if ctx.Err() == nil {
		return err
	}
	return fmt.Errorf("interrupted; %d file(s) %s before that are complete, and no partial file was left", n, done)
}

// loadMaster reads the key file and unwraps the master key.
func loadMaster(keyPath, pwFile string, stdin io.Reader, stderr io.Writer) (*[32]byte, error) {
	kf, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading key file: %w", err)
	}
	pw, err := readPassword(pwFile, stdin, stderr, false)
	if err != nil {
		return nil, err
	}
	return keys.UnwrapMaster(kf, pw)
}

func runSeal(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("seal", stderr)
	key := fs.String("k", "", "key file (required)")
	out := fs.String("o", "", "output directory (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	strength := fs.String("strength", "fast", "custom layer strength: fast, medium or ultra")
	minLen := fs.Int64("min-length", 2048, "minimum output length in characters")
	paranoid := fs.Bool("paranoid", false, "add random extra padding to hide the size")
	remove := fs.Bool("remove-original", false, "delete originals after the sealed copy is verified")
	quiet := fs.Bool("quiet", false, "do not log a line per file (the lines name the originals)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *key == "" || *out == "" {
		return usagef("seal: -k and -o are required")
	}
	if fs.NArg() == 0 {
		return usagef("seal: no paths given")
	}
	st, err := custom.ParseStrength(*strength)
	if err != nil {
		return usagef("seal: %v", err)
	}
	if *minLen < 1 {
		return usagef("seal: --min-length must be at least 1")
	}
	master, err := loadMaster(*key, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	ctx, stop := interruptContext()
	defer stop()
	n, err := backup.SealPaths(master, fs.Args(), backup.SealOptions{
		OutDir: *out, MinChars: *minLen, Paranoid: *paranoid,
		RemoveOriginal: *remove, Strength: st, Log: stderr, Quiet: *quiet, Ctx: ctx,
	})
	if err != nil {
		return interrupted(ctx, err, n, "sealed")
	}
	fmt.Fprintf(stdout, "sealed %d file(s)\n", n)
	return nil
}

func runOpen(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("open", stderr)
	key := fs.String("k", "", "key file (required)")
	out := fs.String("o", "", "output directory (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	force := fs.Bool("force", false, "overwrite existing files")
	quiet := fs.Bool("quiet", false, "do not log a line per file")
	keepGoing := fs.Bool("keep-going", false, "report files that cannot be restored and go on with the others")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *key == "" || *out == "" {
		return usagef("open: -k and -o are required")
	}
	if fs.NArg() == 0 {
		return usagef("open: no paths given")
	}
	master, err := loadMaster(*key, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	ctx, stop := interruptContext()
	defer stop()
	n, err := backup.OpenPaths(master, fs.Args(), backup.OpenOptions{OutDir: *out, Force: *force, Log: stderr, Quiet: *quiet, Ctx: ctx, KeepGoing: *keepGoing})
	var partial *backup.PartialError
	if errors.As(err, &partial) {
		fmt.Fprintf(stdout, "opened %d file(s)\n", n)
		return err
	}
	if err != nil {
		return interrupted(ctx, err, n, "opened")
	}
	fmt.Fprintf(stdout, "opened %d file(s)\n", n)
	return nil
}
