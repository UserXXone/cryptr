package livefs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/UserXXone/cryptr/internal/custom"
)

// repairVol is an encrypted folder built without FUSE: files are written
// through Names and Content directly.
type repairVol struct {
	t   *testing.T
	dir string
	m   *[32]byte
}

func newRepairVol(t *testing.T) *repairVol {
	dir := filepath.Join(t.TempDir(), "vault")
	m := testMaster(t)
	if err := Init(dir, m, custom.Fast); err != nil {
		t.Fatal(err)
	}
	return &repairVol{t, dir, m}
}

// cpath returns the cipher path of the plain path p ("a/b"), creating the
// cipher directories on the way when mkdir is set.
func (r *repairVol) cpath(p string, mkdir bool) string {
	r.t.Helper()
	n := NewNames(r.m)
	dir := r.dir
	parts := strings.Split(p, "/")
	for i, part := range parts {
		iv, _, err := n.ReadDirIV(dir)
		if err != nil {
			r.t.Fatal(err)
		}
		enc, err := n.Encrypt(iv, part)
		if err != nil {
			r.t.Fatal(err)
		}
		dir = filepath.Join(dir, enc)
		if i < len(parts)-1 && mkdir {
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				if err := os.Mkdir(dir, 0o700); err != nil {
					r.t.Fatal(err)
				}
				if err := n.CreateDirIV(dir, nil); err != nil {
					r.t.Fatal(err)
				}
			}
		}
	}
	return dir
}

// put writes data as the plain file p and returns its cipher path.
func (r *repairVol) put(p string, data []byte) string {
	r.t.Helper()
	cp := r.cpath(p, true)
	f, err := os.OpenFile(cp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	c := openContent(r.t, f, r.m)
	if len(data) > 0 {
		mustWrite(r.t, c, data, 0)
	}
	return cp
}

// read returns the plain content of p, and whether it is damaged.
func (r *repairVol) read(p string) ([]byte, bool) {
	r.t.Helper()
	f, err := os.Open(r.cpath(p, false))
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	c, err := OpenContent(f, r.m, custom.Fast)
	if err != nil {
		r.t.Fatal(err)
	}
	d, _ := c.Damaged()
	size, _ := c.Size()
	buf := make([]byte, size)
	n, _ := c.ReadAt(buf, 0)
	return buf[:n], d
}

func (r *repairVol) repair(o RepairOptions) (RepairReport, string) {
	r.t.Helper()
	var log bytes.Buffer
	o.Log = &log
	rep, err := Repair(r.dir, r.m, o)
	if err != nil {
		r.t.Fatalf("Repair: %v\n%s", err, log.String())
	}
	return rep, log.String()
}

func flipByte(t *testing.T, path string, off int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 1)
	f.ReadAt(b, off)
	b[0] ^= 0x55
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}

func TestRepair(t *testing.T) {
	r := newRepairVol(t)
	data := randBytes(t, 3*blockSize+500) // 4 blocks

	r.put("healthy", data)
	torn := r.put("torn-append", data[:5000])
	if err := os.Truncate(torn, CipherSize(4096)+30); err != nil {
		t.Fatal(err)
	}
	badLast := r.put("bad-last-block", data[:3*blockSize])
	flipByte(t, badLast, blockOffset(2)+100)
	midBad := r.put("bad-middle-block", data)
	flipByte(t, midBad, blockOffset(1)+77)
	hdr := r.put("short-header", data[:10])
	if err := os.Truncate(hdr, 20); err != nil {
		t.Fatal(err)
	}
	sub := r.put("sub/dir/deep", data[:9000])
	if err := os.Truncate(sub, CipherSize(8192)+10); err != nil {
		t.Fatal(err)
	}
	// An old final copy of block 0 left behind by a crash between writing
	// the new last block and re-sealing the old one.
	flip := r.put("wrong-flag", data[:blockSize])
	oldBlock0, _ := os.ReadFile(flip)
	{
		f, _ := os.OpenFile(flip, os.O_RDWR, 0)
		c := openContent(t, f, r.m)
		mustWrite(t, c, data[blockSize:2*blockSize], blockSize)
		f.WriteAt(oldBlock0[HeaderLen:], blockOffset(0))
		f.Close()
	}
	junk := filepath.Join(r.dir, "not-a-name")
	os.WriteFile(junk, []byte("junk"), 0o600)

	snapshot := func() map[string][]byte {
		m := map[string][]byte{}
		filepath.Walk(r.dir, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				m[p], _ = os.ReadFile(p)
			}
			return nil
		})
		return m
	}

	// A dry run reports everything and changes nothing.
	before := snapshot()
	rep, log := r.repair(RepairOptions{DryRun: true})
	if rep.Files != 7 || rep.Repaired != 5 || rep.Damaged != 2 {
		t.Fatalf("dry run report %+v\n%s", rep, log)
	}
	for p, b := range snapshot() {
		if !bytes.Equal(b, before[p]) {
			t.Fatalf("dry run changed %s", p)
		}
	}
	for _, want := range []string{"/torn-append: torn tail", "would be cut off", "/sub/dir/deep: torn tail",
		"/bad-middle-block: bytes 4096-8191 do not decrypt", "/short-header: incomplete header",
		"/wrong-flag: blocks with a wrong end marker would be re-sealed", "not-a-name: unknown entry"} {
		if !strings.Contains(log, want) {
			t.Errorf("dry run log lacks %q:\n%s", want, log)
		}
	}

	backup := filepath.Join(t.TempDir(), "backup")
	rep, log = r.repair(RepairOptions{Backup: backup})
	if rep.Files != 7 || rep.Repaired != 5 || rep.Damaged != 2 {
		t.Fatalf("repair report %+v\n%s", rep, log)
	}
	check := func(p string, want []byte) {
		t.Helper()
		got, damaged := r.read(p)
		if damaged || !bytes.Equal(got, want) {
			t.Errorf("%s after repair: %d bytes, damaged %v; want %d bytes", p, len(got), damaged, len(want))
		}
	}
	check("healthy", data)
	check("torn-append", data[:4096])
	check("bad-last-block", data[:2*blockSize])
	check("short-header", nil)
	check("sub/dir/deep", data[:8192])
	check("wrong-flag", data[:2*blockSize])
	// The middle block stays unreadable; the blocks around it read.
	if got, d := r.read("bad-middle-block"); d || !bytes.Equal(got, data[:blockSize]) {
		t.Errorf("bad-middle-block: read %d bytes before the bad block, damaged %v; want the first block", len(got), d)
	}
	// Backups hold the files as they were before the repair.
	for _, cp := range []string{torn, badLast, hdr, sub, flip} {
		rel, _ := filepath.Rel(r.dir, cp)
		b, err := os.ReadFile(filepath.Join(backup, rel))
		if err != nil || !bytes.Equal(b, before[cp]) {
			t.Errorf("backup of %s: %v", rel, err)
		}
	}
	if _, err := os.Stat(junk); err != nil {
		t.Error("unknown entry was removed")
	}

	// A second run finds only the damage it cannot fix.
	rep, log = r.repair(RepairOptions{})
	if rep.Repaired != 0 || rep.Damaged != 2 {
		t.Fatalf("second run %+v\n%s", rep, log)
	}
}

func TestRepairRefusesMountedFolder(t *testing.T) {
	r := newRepairVol(t)
	lock, err := lockFolder(r.dir, NewNames(r.m).DirIVName())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := Repair(r.dir, r.m, RepairOptions{}); err == nil || !strings.Contains(err.Error(), "unmount it first") {
		t.Fatalf("Repair of a locked folder: %v", err)
	}
	if _, err := Repair(r.dir, r.m, RepairOptions{Backup: filepath.Join(r.dir, "b")}); err == nil {
		t.Fatal("backup inside the folder accepted")
	}
}
