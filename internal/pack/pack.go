// Package pack dosya/klasör ile payload akışı arasında dönüşüm, tar, yol güvenliği
// ve ağaç özeti (değişiklik tespiti) işlerini yapar (SPEC §2, §4).
//
// Bu paket şifrelemeyle ilgilenmez. Hata mesajları dosya/klasör adı ya da yol içermez.
package pack

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// KindFile payload'ın tek dosya olduğunu belirtir.
	KindFile byte = 0x01
	// KindDir payload'ın klasör (tar akışı) olduğunu belirtir.
	KindDir byte = 0x02
	// MaxNameLen taban adın en büyük bayt uzunluğudur.
	MaxNameLen = 1024
)

var (
	// ErrBadPayload payload'ın biçimi ya da içeriği geçersiz olduğunda döner (yol içermez).
	ErrBadPayload = errors.New("Dosya içeriği geçersiz.")
	// ErrBadName bir ad kurallara uymuyorsa döner (yol içermez).
	ErrBadName = errors.New("Ad desteklenmiyor.")
	// ErrNotSupported kaynak ne normal dosya ne de klasörse döner.
	ErrNotSupported = errors.New("Yalnızca normal dosya ve klasör desteklenir.")
)

// opError yol içermeyen, işlem türünü söyleyen bir hatadır; alttaki neden Unwrap ile erişilebilir.
type opError struct {
	op    string
	cause error
}

func (e *opError) Error() string {
	switch {
	case errors.Is(e.cause, fs.ErrNotExist):
		return e.op + ": bulunamadı."
	case errors.Is(e.cause, fs.ErrPermission):
		return e.op + ": erişim izni yok."
	case errors.Is(e.cause, fs.ErrExist):
		return e.op + ": zaten var."
	}
	return e.op + ": " + e.cause.Error() + "."
}

func (e *opError) Unwrap() error { return e.cause }

// wrapOp hatadaki yolu atar (PathError/LinkError iç hatasına iner) ve işlem türüyle sarar.
func wrapOp(op string, err error) error {
	if err == nil {
		return nil
	}
	var oe *opError
	if errors.As(err, &oe) || errors.Is(err, ErrBadPayload) || errors.Is(err, ErrBadName) || errors.Is(err, ErrNotSupported) {
		return err
	}
	cause := err
	for {
		var pe *fs.PathError
		var le *os.LinkError
		if errors.As(cause, &pe) {
			cause = pe.Err
		} else if errors.As(cause, &le) {
			cause = le.Err
		} else {
			break
		}
	}
	return &opError{op: op, cause: cause}
}

// ---- ad kuralları ----

func badRune(r rune) bool { return r == '/' || r == '\\' || r == ':' || r == 0 }

// ValidateName taban ad kurallarını denetler: 1..MaxNameLen bayt, geçerli UTF-8,
// '/', '\\', ':' ve NUL yok, "." ya da ".." değil.
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > MaxNameLen || !utf8.ValidString(name) {
		return ErrBadName
	}
	if name == "." || name == ".." {
		return ErrBadName
	}
	if strings.IndexFunc(name, badRune) >= 0 {
		return ErrBadName
	}
	return nil
}

// ---- yazma ----

type trackWriter struct {
	w   io.Writer
	err error
}

func (t *trackWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

// WritePayload srcPath'teki dosya ya da klasörü payload olarak w'ye yazar:
// tür(1) ‖ ad_uzunluğu(2, BE) ‖ ad ‖ içerik.
func WritePayload(w io.Writer, srcPath string) error {
	abs, err := filepath.Abs(srcPath)
	if err != nil {
		return wrapOp("Yol çözümlenemedi", err)
	}
	st, err := os.Lstat(abs)
	if err != nil {
		return wrapOp("Kaynak okunamadı", err)
	}
	var kind byte
	switch {
	case st.Mode().IsRegular():
		kind = KindFile
	case st.IsDir():
		kind = KindDir
	default:
		return ErrNotSupported
	}
	name := filepath.Base(abs)
	if err := ValidateName(name); err != nil {
		return err
	}
	tw := &trackWriter{w: w}
	err = writePayload(tw, abs, name, kind)
	if err != nil && tw.err != nil {
		return tw.err // alttaki yazıcının hatası aynen
	}
	return err
}

func writePayload(w io.Writer, abs, name string, kind byte) error {
	head := make([]byte, 3, 3+len(name))
	head[0] = kind
	binary.BigEndian.PutUint16(head[1:], uint16(len(name)))
	head = append(head, name...)
	if _, err := w.Write(head); err != nil {
		return err
	}
	if kind == KindFile {
		return copyFileTo(w, abs)
	}
	return writeTar(w, abs)
}

func copyFileTo(w io.Writer, full string) error {
	f, err := os.Open(full)
	if err != nil {
		return wrapOp("Dosya okunamadı", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return wrapOp("Dosya okunamadı", err)
	}
	if !st.Mode().IsRegular() {
		return ErrNotSupported
	}
	rd := &readErrSplit{r: f}
	if _, err := io.Copy(w, rd); err != nil {
		if rd.err != nil {
			return wrapOp("Dosya okunamadı", rd.err)
		}
		return err
	}
	return nil
}

// readErrSplit kaynak dosyadan gelen okuma hatalarını yazma hatalarından ayırt etmek için.
type readErrSplit struct {
	r   io.Reader
	err error
}

func (r *readErrSplit) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// walkTree kökün altını sıralı gezer; yalnızca normal dosya ve klasörler bildirilir
// (sembolik bağlar ve özel dosyalar atlanır). Öğe adları denetlenir.
func walkTree(root string, fn func(rel string, isDir bool, full string) error) error {
	var rec func(dir, rel string) error
	rec = func(dir, rel string) error {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return wrapOp("Klasör okunamadı", err)
		}
		for _, e := range ents {
			name := e.Name()
			typ := e.Type()
			if !typ.IsRegular() && !typ.IsDir() {
				continue
			}
			if ValidateName(name) != nil {
				return ErrBadName
			}
			r := name
			if rel != "" {
				r = rel + "/" + name
			}
			full := filepath.Join(dir, name)
			if typ.IsDir() {
				if err := fn(r, true, full); err != nil {
					return err
				}
				if err := rec(full, r); err != nil {
					return err
				}
			} else if err := fn(r, false, full); err != nil {
				return err
			}
		}
		return nil
	}
	return rec(root, "")
}

func writeTar(w io.Writer, root string) error {
	tw := tar.NewWriter(w)
	err := walkTree(root, func(rel string, isDir bool, full string) error {
		if isDir {
			st, err := os.Stat(full)
			if err != nil {
				return wrapOp("Klasör okunamadı", err)
			}
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir, Name: rel + "/", Mode: 0o700,
				ModTime: st.ModTime(), Format: tar.FormatPAX,
			})
		}
		f, err := os.Open(full)
		if err != nil {
			return wrapOp("Dosya okunamadı", err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return wrapOp("Dosya okunamadı", err)
		}
		if !st.Mode().IsRegular() {
			return nil // arada değişmiş: atla
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg, Name: rel, Mode: 0o600, Size: st.Size(),
			ModTime: st.ModTime(), Format: tar.FormatPAX,
		}); err != nil {
			return err
		}
		rd := &readErrSplit{r: f}
		if _, err := io.CopyN(tw, rd, st.Size()); err != nil {
			if rd.err != nil {
				return wrapOp("Dosya okunamadı", rd.err)
			}
			if err == io.EOF {
				return wrapOp("Dosya okunamadı", errors.New("dosya yazma sırasında değişti"))
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// ---- okuma ----

type trackReader struct {
	r   io.Reader
	err error // ilk "gerçek" okuma hatası (EOF/UnexpectedEOF hariç)
}

func (t *trackReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF && t.err == nil {
		t.err = err
	}
	return n, err
}

// ReadPayload payload'ı destDir altına açar ve oluşturulan öğenin tam yolunu (destDir/ad) döner.
// destDir var olmalı; destDir/ad zaten varsa hata verilir (üzerine yazma yok).
func ReadPayload(r io.Reader, destDir string) (string, error) {
	tr := &trackReader{r: r}
	out, err := readPayload(tr, destDir)
	if err != nil {
		if tr.err != nil {
			return "", tr.err // alttaki okuyucunun hatası aynen
		}
		return "", err
	}
	return out, nil
}

func readPayload(r io.Reader, destDir string) (out string, err error) {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", ErrBadPayload
	}
	kind := head[0]
	n := int(binary.BigEndian.Uint16(head[1:]))
	if (kind != KindFile && kind != KindDir) || n == 0 || n > MaxNameLen {
		return "", ErrBadPayload
	}
	nameBuf := make([]byte, n)
	if _, err := io.ReadFull(r, nameBuf); err != nil {
		return "", ErrBadPayload
	}
	name := string(nameBuf)
	if ValidateName(name) != nil {
		return "", ErrBadPayload
	}

	if st, err := os.Stat(destDir); err != nil {
		return "", wrapOp("Hedef klasör kullanılamıyor", err)
	} else if !st.IsDir() {
		return "", wrapOp("Hedef klasör kullanılamıyor", errors.New("klasör değil"))
	}
	dest := filepath.Join(destDir, name)
	if _, err := os.Lstat(dest); err == nil {
		return "", wrapOp("Hedef oluşturulamadı", fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", wrapOp("Hedef denetlenemedi", err)
	}

	created := false
	defer func() {
		if err != nil && created {
			_ = os.RemoveAll(dest)
		}
	}()

	if kind == KindFile {
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", wrapOp("Dosya oluşturulamadı", err)
		}
		created = true
		if err := copyToFile(f, r); err != nil {
			return "", err
		}
		return dest, nil
	}

	if err := os.Mkdir(dest, 0o700); err != nil {
		return "", wrapOp("Klasör oluşturulamadı", err)
	}
	created = true
	if err := extractTar(r, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// copyToFile r'yi f'ye kopyalar ve f'yi kapatır. Okuma hatası aynen, yazma hatası sadeleştirilerek döner.
func copyToFile(f *os.File, r io.Reader) error {
	rd := &readErrSplit{r: r}
	_, err := io.Copy(f, rd)
	cerr := f.Close()
	if err != nil {
		if rd.err != nil {
			return rd.err
		}
		return wrapOp("Dosya yazılamadı", err)
	}
	if cerr != nil {
		return wrapOp("Dosya yazılamadı", cerr)
	}
	return nil
}

// cleanTarName tar giriş adını denetler ve '/' ayırıcılı, temiz, göreli yolu döner.
// "." (kök) için boş dize döner.
func cleanTarName(name string) (string, error) {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return "", ErrBadPayload
	}
	for _, c := range strings.Split(name, "/") {
		if c == ".." {
			return "", ErrBadPayload
		}
	}
	c := path.Clean(name)
	if c == "." {
		return "", nil
	}
	for _, comp := range strings.Split(c, "/") {
		if comp == "" || comp == "." || comp == ".." {
			return "", ErrBadPayload
		}
	}
	return c, nil
}

type dirTime struct {
	path string
	mod  time.Time
}

func extractTar(r io.Reader, root string) error {
	tr := tar.NewReader(r)
	const (
		isFile = iota + 1
		isImplicitDir
		isDir
	)
	seen := map[string]int{}
	var dirs []dirTime

	ensureDir := func(rel string) error { // rel: temiz göreli klasör yolu
		parts := strings.Split(rel, "/")
		for i := range parts {
			p := strings.Join(parts[:i+1], "/")
			switch seen[p] {
			case isFile:
				return ErrBadPayload
			case 0:
				if err := os.Mkdir(filepath.Join(root, filepath.FromSlash(p)), 0o700); err != nil {
					return wrapOp("Klasör oluşturulamadı", err)
				}
				seen[p] = isImplicitDir
			}
		}
		return nil
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return badTar(err)
		}
		rel, err := cleanTarName(hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if rel == "" {
				continue
			}
			if seen[rel] == isDir || seen[rel] == isFile {
				return ErrBadPayload
			}
			if !within(root, filepath.Join(root, filepath.FromSlash(rel))) {
				return ErrBadPayload
			}
			if d := path.Dir(rel); d != "." {
				if err := ensureDir(d); err != nil {
					return err
				}
			}
			if seen[rel] == 0 {
				if err := os.Mkdir(filepath.Join(root, filepath.FromSlash(rel)), 0o700); err != nil {
					return wrapOp("Klasör oluşturulamadı", err)
				}
			}
			seen[rel] = isDir
			dirs = append(dirs, dirTime{rel, hdr.ModTime})
		case tar.TypeReg, tar.TypeRegA:
			if rel == "" || seen[rel] != 0 {
				return ErrBadPayload
			}
			target := filepath.Join(root, filepath.FromSlash(rel))
			if !within(root, target) {
				return ErrBadPayload
			}
			if d := path.Dir(rel); d != "." {
				if err := ensureDir(d); err != nil {
					return err
				}
			}
			seen[rel] = isFile
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return wrapOp("Dosya oluşturulamadı", err)
			}
			if err := copyTarFile(f, tr); err != nil {
				return err
			}
			if !hdr.ModTime.IsZero() {
				if err := os.Chtimes(target, hdr.ModTime, hdr.ModTime); err != nil {
					return wrapOp("Dosya zamanı ayarlanamadı", err)
				}
			}
		default:
			return ErrBadPayload
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if dirs[i].mod.IsZero() {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(dirs[i].path))
		if err := os.Chtimes(p, dirs[i].mod, dirs[i].mod); err != nil {
			return wrapOp("Klasör zamanı ayarlanamadı", err)
		}
	}
	return nil
}

func copyTarFile(f *os.File, tr *tar.Reader) error {
	// tar okuyucusundan gelen hata ya tar'ın kendi (bozuk/kesik) hatası ya da alttaki okuyucunun
	// hatasıdır; ikincisi ReadPayload'da trackReader ile aynen döndürülür.
	rd := &readErrSplit{r: tr}
	_, err := io.Copy(f, rd)
	cerr := f.Close()
	if err != nil {
		if rd.err != nil {
			return badTar(rd.err)
		}
		return wrapOp("Dosya yazılamadı", err)
	}
	if cerr != nil {
		return wrapOp("Dosya yazılamadı", cerr)
	}
	return nil
}

// badTar tar okuyucusunun hatasını ErrBadPayload'a çevirir. (Alttaki okuyucunun hatası
// ReadPayload'da trackReader üzerinden önceliklidir.)
func badTar(error) error { return ErrBadPayload }

// within target'ın root altında kaldığını doğrular.
func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ---- özet ----

// TreeDigest değişiklik tespiti için içerik özeti döner (SHA-256). Tek dosyada içeriğin özeti;
// klasörde göreli yolları sıralı gezip her öğe için (tür, göreli yol, dosyaysa boyut ve içerik).
// Değiştirilme zamanı ve izinler girmez.
func TreeDigest(p string) ([32]byte, error) {
	var zero [32]byte
	st, err := os.Lstat(p)
	if err != nil {
		return zero, wrapOp("Özet için okunamadı", err)
	}
	h := sha256.New()
	switch {
	case st.Mode().IsRegular():
		if err := hashFile(h, p); err != nil {
			return zero, err
		}
	case st.IsDir():
		var lenBuf [8]byte
		err := walkTree(p, func(rel string, isDir bool, full string) error {
			tag := byte(KindFile)
			if isDir {
				tag = KindDir
			}
			h.Write([]byte{tag})
			binary.BigEndian.PutUint64(lenBuf[:], uint64(len(rel)))
			h.Write(lenBuf[:])
			h.Write([]byte(rel))
			if isDir {
				return nil
			}
			return hashFileFramed(h, full)
		})
		if err != nil {
			return zero, err
		}
	default:
		return zero, ErrNotSupported
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func hashFile(h io.Writer, full string) error {
	f, err := os.Open(full)
	if err != nil {
		return wrapOp("Özet için okunamadı", err)
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return wrapOp("Özet için okunamadı", err)
	}
	return nil
}

// hashFileFramed boyut ‖ içerik yazar; boyut okunan gerçek bayt sayısıdır.
func hashFileFramed(h io.Writer, full string) error {
	f, err := os.Open(full)
	if err != nil {
		return wrapOp("Özet için okunamadı", err)
	}
	defer f.Close()
	// Boyut içerikten önce yazıldığı için önce Stat; dosya bu sırada değişirse hata.
	st, err := f.Stat()
	if err != nil {
		return wrapOp("Özet için okunamadı", err)
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(st.Size()))
	h.Write(b[:])
	n, err := io.CopyN(h, f, st.Size())
	if err != nil || n != st.Size() {
		return wrapOp("Özet için okunamadı", errors.New("dosya okunurken değişti"))
	}
	return nil
}
