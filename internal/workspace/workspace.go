package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"agj/internal/config"
)

const hexLen = 16

func randHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", wrap("Rastgele sayı üretilemedi", err)
	}
	return hex.EncodeToString(b), nil
}

// NewTempDir os.TempDir() altında agj-<16 hex> klasörünü 0700 izniyle açar.
func NewTempDir() (string, error) {
	for i := 0; i < 20; i++ {
		h, err := randHex(hexLen / 2)
		if err != nil {
			return "", err
		}
		p := filepath.Join(os.TempDir(), config.TempPrefix+h)
		err = os.Mkdir(p, 0o700)
		if err == nil {
			return p, nil
		}
		if !os.IsExist(err) {
			return "", wrap("Geçici klasör oluşturulamadı", err)
		}
	}
	return "", wrap("Geçici klasör oluşturulamadı", fs.ErrExist)
}

func isTempName(name string) bool {
	if !strings.HasPrefix(name, config.TempPrefix) {
		return false
	}
	rest := name[len(config.TempPrefix):]
	if len(rest) != hexLen {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// CleanupLeftovers geçici klasörde desene uyan artık KLASÖRLERİ siler.
func CleanupLeftovers() (found, removed int) {
	root := os.TempDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !isTempName(e.Name()) {
			continue
		}
		found++
		if RemoveTree(filepath.Join(root, e.Name())) == nil {
			removed++
		}
	}
	return found, removed
}

// RemoveTree ağacı siler (geri dönüşüm kutusuna gitmez). İlk deneme başarısızsa
// salt okunur bitlerini kaldırıp bir kez daha dener.
func RemoveTree(path string) error {
	err := os.RemoveAll(path)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, werr error) error {
		if d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	if err2 := os.RemoveAll(path); err2 != nil {
		return wrap("Geçici klasör silinemedi", err2)
	}
	return nil
}

// IsInUse hatanın dosyanın başka bir süreçte açık/kilitli olmasından
// kaynaklanıp kaynaklanmadığını söyler (yalnızca Windows'ta anlamlı).
func IsInUse(err error) bool {
	return isInUse(err)
}

// ExeDir çalışan exe'nin (sembolik bağlar çözülmüş) klasörüdür.
func ExeDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", wrap("Program konumu bulunamadı", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", wrap("Program konumu bulunamadı", err)
	}
	return filepath.Dir(exe), nil
}

// UniqueName dir içinde var olmayan 8 hex + ext adının tam yolunu döner.
func UniqueName(dir, ext string) (string, error) {
	for i := 0; i < 100; i++ {
		h, err := randHex(4)
		if err != nil {
			return "", err
		}
		p := filepath.Join(dir, h+ext)
		_, err = os.Lstat(p)
		if err == nil {
			continue
		}
		if os.IsNotExist(err) {
			return p, nil
		}
		return "", wrap("Dosya adı üretilemedi", err)
	}
	return "", wrap("Dosya adı üretilemedi", fs.ErrExist)
}

// FindInUse root altında başka bir süreç tarafından açık tutulan (paylaşımsız
// açılamayan) normal dosya olup olmadığına bakar. Yalnızca Windows'ta anlamlıdır;
// diğer sistemlerde her zaman false döner. Hiçbir şey değiştirmez.
func FindInUse(root string) (bool, error) {
	found := false
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.Type().IsRegular() {
			return nil
		}
		busy, err := fileInUse(p)
		if err != nil {
			return err
		}
		if busy {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, wrap("Geçici dosyalar denetlenemedi", err)
	}
	return found, nil
}
