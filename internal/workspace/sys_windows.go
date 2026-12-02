//go:build windows

package workspace

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isInUse(err error) bool {
	var errno windows.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION, windows.ERROR_ACCESS_DENIED:
		return true
	}
	return false
}

// syncDir Windows'ta gerekmez.
func syncDir(dir string) {}

// fileInUse dosyayı paylaşımsız açmayı dener; paylaşım/kilit ihlali kullanımda demektir.
func fileInUse(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		var errno windows.Errno
		if errors.As(err, &errno) {
			switch errno {
			case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION:
				return true, nil
			case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
				return false, nil
			}
		}
		return false, err
	}
	_ = windows.CloseHandle(h)
	return false, nil
}
