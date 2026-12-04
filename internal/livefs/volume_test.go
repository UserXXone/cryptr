package livefs

import (
	"strings"
	"testing"

	"github.com/UserXXone/cryptr/internal/custom"
)

// TestOpenVolumeRejectsV1: a folder whose root dir IV carries only the
// strength byte was made by format v1 and is refused with a clear message.
func TestOpenVolumeRejectsV1(t *testing.T) {
	dir := t.TempDir()
	m := testMaster(t)
	if err := NewNames(m).CreateDirIV(dir, []byte{byte(custom.Fast)}); err != nil {
		t.Fatal(err)
	}
	if _, err := openCore(dir, m); err == nil || !strings.Contains(err.Error(), "format v1") {
		t.Fatalf("openCore(v1 folder) = %v, want a format v1 error", err)
	}
	dir2 := t.TempDir()
	if err := NewNames(m).CreateDirIV(dir2, []byte{byte(custom.Fast), FormatVersion + 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := openCore(dir2, m); err == nil || !strings.Contains(err.Error(), "unsupported folder format") {
		t.Fatalf("openCore(future folder) = %v", err)
	}
}
