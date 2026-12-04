package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/UserXXone/cryptr/internal/livefs"
)

// runRepair checks an unmounted encrypted folder and fixes what a crash can
// leave behind. Exit status 0: nothing is left damaged. 1: damage that needs
// a backup remains, or (with --dry-run) damage was found, or an error.
func runRepair(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("repair", stderr)
	key := fs.String("k", "", "key file (required)")
	pwFile := fs.String("password-file", "", "read the password from this file")
	dry := fs.Bool("dry-run", false, "only report what would be repaired")
	backup := fs.String("backup", "", "copy changed cipher files here first (default DIR.repair-TIME next to DIR)")
	noBackup := fs.Bool("no-backup", false, "do not keep copies of changed cipher files")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *key == "" {
		return usagef("repair: -k is required")
	}
	if fs.NArg() != 1 {
		return usagef("repair: expected exactly one DIR")
	}
	if *noBackup && *backup != "" {
		return usagef("repair: --backup and --no-backup exclude each other")
	}
	dir := fs.Arg(0)
	master, err := loadMaster(*key, *pwFile, stdin, stderr)
	if err != nil {
		return err
	}
	o := livefs.RepairOptions{DryRun: *dry, Log: stderr}
	if !*noBackup && !*dry {
		o.Backup = *backup
		if o.Backup == "" {
			o.Backup = filepath.Clean(dir) + ".repair-" + time.Now().Format("20060102-150405")
		}
	}
	rep, err := livefs.Repair(dir, master, o)
	if err != nil {
		return err
	}
	verb := "repaired"
	if *dry {
		verb = "to repair"
	}
	fmt.Fprintf(stdout, "checked %d file(s): %d %s, %d damaged beyond repair\n", rep.Files, rep.Repaired, verb, rep.Damaged)
	if rep.Repaired > 0 && o.Backup != "" {
		fmt.Fprintf(stdout, "copies of the files as they were before the repair are in %s\n", o.Backup)
	}
	switch {
	case rep.Damaged > 0:
		return fmt.Errorf("%d file(s) or entries are damaged beyond repair (see above); restore them from a backup", rep.Damaged)
	case *dry && rep.Repaired > 0:
		return fmt.Errorf("damage found; run without --dry-run to repair it")
	}
	return nil
}
