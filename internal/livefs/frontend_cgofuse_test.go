//go:build linux && cgofuse

package livefs

// pathFront tells the shared mount tests (fs_test.go) which file system they
// run on: true for the path-based (cgofuse) one, which Windows uses.
const pathFront = true
