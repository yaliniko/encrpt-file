package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// wrap hatayı yol içermeyen Türkçe bir mesajla sarar; altta yatan sistem
// hatası (fs.ErrNotExist, fs.ErrPermission vb.) errors.Is ile tanınabilir kalır.
func wrap(msg string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", msg, stripPath(err))
}

func stripPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return stripPath(pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return stripPath(le.Err)
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		return stripPath(se.Err)
	}
	return err
}
