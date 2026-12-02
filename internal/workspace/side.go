package workspace

import (
	"io/fs"
	"os"
	"path/filepath"
)

// SideFile hedefle aynı klasörde açılan geçici yan dosyadır.
type SideFile struct {
	f     *os.File
	path  string
	final string
	done  bool // Commit başarılı oldu
}

// CreateSide finalPath ile aynı klasörde rastgele <8hex>.tmp dosyası açar (O_EXCL, 0600).
func CreateSide(finalPath string) (*SideFile, error) {
	dir := filepath.Dir(finalPath)
	for i := 0; i < 20; i++ {
		h, err := randHex(4)
		if err != nil {
			return nil, err
		}
		p := filepath.Join(dir, h+".tmp")
		f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return &SideFile{f: f, path: p, final: finalPath}, nil
		}
		if !os.IsExist(err) {
			return nil, wrap("Geçici dosya oluşturulamadı", err)
		}
	}
	return nil, wrap("Geçici dosya oluşturulamadı", fs.ErrExist)
}

// File yan dosyanın tutamacıdır.
func (s *SideFile) File() *os.File { return s.f }

// Path yan dosyanın yoludur.
func (s *SideFile) Path() string { return s.path }

// Commit fsync yapar, kapatır ve hedefin üzerine yeniden adlandırır.
// Başarısız olursa yan dosya yerinde kalır; Abort ile silinmelidir.
func (s *SideFile) Commit() error {
	if s.done {
		return nil
	}
	if err := s.f.Sync(); err != nil {
		return wrap("Dosya diske yazılamadı", err)
	}
	if err := s.f.Close(); err != nil {
		return wrap("Dosya kapatılamadı", err)
	}
	if err := os.Rename(s.path, s.final); err != nil {
		return wrap("Dosya yerine konamadı", err)
	}
	s.done = true
	syncDir(filepath.Dir(s.final))
	return nil
}

// Abort yan dosyayı kapatıp siler; Commit'ten sonra bir şey yapmaz.
func (s *SideFile) Abort() {
	if s.done {
		return
	}
	_ = s.f.Close()
	_ = os.Remove(s.path)
}
