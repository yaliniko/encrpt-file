package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"agj/internal/config"
	"agj/internal/format"
	"agj/internal/pack"
	"agj/internal/recovery"
	"agj/internal/workspace"
)

// encrypt src dosya/klasörünü aynı klasörde rastgele adlı bir .agj'ye şifreler
// ve doğrulandıktan sonra orijinali siler.
func (a *App) encrypt(src string) error {
	abs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	if a.isSelf(abs) {
		return errSelf
	}
	pub, err := a.currentPub()
	if err != nil {
		if errors.Is(err, recovery.ErrBadPubFile) {
			return errors.New("Kurtarma anahtarı dosyası bozuk; şifreleme yapılmadı.")
		}
		return err
	}
	if pub == nil {
		a.Con.Println("Uyarı: Kurtarma anahtarı kurulmamış; bu dosyanın kurtarma kutusu olmayacak.")
	}
	st, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	pw, err := a.Con.ReadNewPassword()
	if err != nil {
		return err
	}
	defer wipe(pw)
	salt, kek, err := a.newKEK(pw)
	if err != nil {
		return err
	}
	fileKey, err := format.NewFileKey()
	if err != nil {
		return errors.New("Rastgele sayı üretilemedi.")
	}
	h, err := buildHeader(salt, kek, fileKey, pub)
	if err != nil {
		return err
	}
	target, err := workspace.UniqueName(filepath.Dir(abs), config.Extension)
	if err != nil {
		return err
	}
	err = sealNew(target, h, kek, fileKey, func(w io.Writer) error {
		return pack.WritePayload(w, abs)
	})
	if err != nil {
		return err
	}
	a.Con.Printf("Şifrelendi: %s\n", filepath.Base(target))
	var rmErr error
	if st.IsDir() {
		rmErr = workspace.RemoveTree(abs)
	} else {
		rmErr = workspace.RemoveTree(abs)
	}
	if rmErr != nil {
		a.Con.Println("Şifreli dosya oluşturuldu ama orijinal silinemedi; elle silin.")
	} else {
		a.Con.Println("Orijinal silindi.")
	}
	return nil
}

var errSelf = errors.New("Aracın kendi klasörü ya da dosyaları şifrelenemez.")

func canon(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

// isSelf src; çalışan exe, kurtarma.pub, ExeDir ya da ExeDir'i içeren bir klasörse true.
func (a *App) isSelf(src string) bool {
	s := canon(src)
	if exe, err := os.Executable(); err == nil && canon(exe) == s {
		return true
	}
	if canon(filepath.Join(a.ExeDir, config.RecoveryPubFile)) == s {
		return true
	}
	rel, err := filepath.Rel(s, canon(a.ExeDir))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
