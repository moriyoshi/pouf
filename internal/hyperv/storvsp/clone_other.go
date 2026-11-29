//go:build !linux

package storvsp

// Other hosts retain the existing qemu-img conversion path.
func cloneRawDisk(_, _ string) (bool, error) { return false, nil }
