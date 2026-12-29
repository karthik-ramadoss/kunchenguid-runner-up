//go:build !windows

package agent

import "os"

// The Windows job host has no real account lifecycle on this platform.
func replaceAccountRecords(from, to string) error { return os.Rename(from, to) }
