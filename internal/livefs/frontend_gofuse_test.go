//go:build linux && !cgofuse

package livefs

// pathFront tells the shared mount tests (fs_test.go) which file system they
// run on: false for the go-fuse one.
const pathFront = false
