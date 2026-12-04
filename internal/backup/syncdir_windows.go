package backup

// syncDir does nothing on Windows: directories cannot be flushed there, and
// NTFS journals the rename itself.
func syncDir(dir string) error { return nil }
