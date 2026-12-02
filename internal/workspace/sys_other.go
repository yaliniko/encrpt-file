//go:build !windows

package workspace

import "os"

func isInUse(err error) bool { return false }

// syncDir klasör girdisini diske yazdırır (hatalar yutulur).
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func fileInUse(path string) (bool, error) { return false, nil }
