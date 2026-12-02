package app

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
	"syscall"

	"agj/internal/format"
	"agj/internal/workspace"
)

// errVerify yazılan dosyanın doğrulanamadığını bildirir.
var errVerify = errors.New("Doğrulama başarısız; işlem geri alındı.")

// diskFull hatanın "disk dolu" olup olmadığını söyler.
func diskFull(err error) bool {
	if runtime.GOOS == "windows" {
		var en syscall.Errno
		if errors.As(err, &en) {
			return en == 112 || en == 39 // ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL
		}
		return false
	}
	return errors.Is(err, syscall.ENOSPC)
}

// userMsg hatayı kullanıcıya gösterilebilir, yol içermeyen bir mesaja çevirir.
func userMsg(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, format.ErrOpen):
		return format.ErrOpen.Error()
	case workspace.IsInUse(err):
		return "Dosya başka bir programda açık ya da erişim engellendi."
	case diskFull(err):
		return "Disk dolu."
	case errors.Is(err, fs.ErrNotExist):
		return "Dosya bulunamadı."
	case errors.Is(err, fs.ErrPermission):
		return "İzin yok."
	case errors.Is(err, io.EOF):
		return "Girdi kapandı."
	}
	var pe *fs.PathError
	var le *os.LinkError
	var se *os.SyscallError
	if errors.As(err, &pe) || errors.As(err, &le) || errors.As(err, &se) {
		return "Dosya işlemi başarısız."
	}
	return err.Error()
}
