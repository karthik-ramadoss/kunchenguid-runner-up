package agent

import "golang.org/x/sys/windows"

// Replace the protected, fully written account journal atomically. Write-through
// prevents policy creation being authorized by a merely buffered rename.
func replaceAccountRecords(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
