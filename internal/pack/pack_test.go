package pack

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mkPayload(kind byte, name string, content []byte) []byte {
	b := []byte{kind, 0, 0}
	binary.BigEndian.PutUint16(b[1:], uint16(len(name)))
	b = append(b, name...)
	return append(b, content...)
}

type tent struct {
	name, link string
	typ        byte
	body       string
}

func mkTar(t *testing.T, ents ...tent) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range ents {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: 0o644, Size: int64(len(e.body)), Format: tar.FormatPAX}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func write(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func pack(t *testing.T, src string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := WritePayload(&b, src); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func noLeak(t *testing.T, err error, dir string) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), filepath.Base(filepath.Dir(dir))) {
		t.Errorf("hata mesajı yol içeriyor: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), dir) {
		t.Errorf("hata mesajı yol içeriyor: %v", err)
	}
}

func TestRoundTripFile(t *testing.T) {
	for _, size := range []int{0, 1, 1 << 20} {
		tmp := t.TempDir()
		data := bytes.Repeat([]byte{0xAB, 0x01, 0x7F}, size/3+1)[:size]
		src := filepath.Join(tmp, "Ödev Ğüşiöç.txt")
		write(t, src, data)
		pl := pack(t, src)
		if pl[0] != KindFile {
			t.Fatal("tür")
		}
		dest := filepath.Join(tmp, "out")
		os.Mkdir(dest, 0o755)
		got, err := ReadPayload(bytes.NewReader(pl), dest)
		if err != nil {
			t.Fatal(err)
		}
		if got != filepath.Join(dest, "Ödev Ğüşiöç.txt") {
			t.Fatalf("yol %q", got)
		}
		b, _ := os.ReadFile(got)
		if !bytes.Equal(b, data) {
			t.Fatalf("içerik farklı (boyut %d)", size)
		}
		d1, _ := TreeDigest(src)
		d2, err := TreeDigest(got)
		if err != nil || d1 != d2 {
			t.Fatal("özet farklı")
		}
		// ikinci açış: zaten var
		if _, err := ReadPayload(bytes.NewReader(pl), dest); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("beklenen ErrExist, %v", err)
		} else {
			noLeak(t, err, tmp)
		}
		if b2, _ := os.ReadFile(got); !bytes.Equal(b2, data) {
			t.Fatal("var olan dosya bozuldu")
		}
	}
}

func buildTree(t *testing.T, root string) {
	write(t, filepath.Join(root, "a.txt"), []byte("merhaba"))
	write(t, filepath.Join(root, "iç", "derin", "b.bin"), bytes.Repeat([]byte{7}, 100000))
	write(t, filepath.Join(root, ".gizli"), []byte("gizli"))
	write(t, filepath.Join(root, "boşluklu ad", "Ödev Ğüşiöç"), []byte("x"))
	write(t, filepath.Join(root, strings.Repeat("u", 200)+".txt"), []byte("uzun"))
	if err := os.MkdirAll(filepath.Join(root, "boş", "alt"), 0o755); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(root, "salt-okunur.txt")
	write(t, ro, []byte("ro"))
	os.Chmod(ro, 0o444)
	old := time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	os.Chtimes(filepath.Join(root, "a.txt"), old, old)
	os.Chtimes(filepath.Join(root, "boş", "alt"), old, old)
}

func TestRoundTripDir(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "Ödev Ğüşiöç")
	buildTree(t, src)
	pl := pack(t, src)
	if pl[0] != KindDir {
		t.Fatal("tür")
	}
	dest := filepath.Join(tmp, "out")
	os.Mkdir(dest, 0o755)
	got, err := ReadPayload(bytes.NewReader(pl), dest)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "Ödev Ğüşiöç" {
		t.Fatal("ad")
	}
	d1, err := TreeDigest(src)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := TreeDigest(got)
	if err != nil || d1 != d2 {
		t.Fatalf("özet farklı %v", err)
	}
	if st, err := os.Stat(filepath.Join(got, "boş", "alt")); err != nil || !st.IsDir() {
		t.Fatal("boş klasör yok")
	} else if !st.ModTime().Equal(time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)) {
		t.Fatalf("klasör mtime %v", st.ModTime())
	}
	st, err := os.Stat(filepath.Join(got, "a.txt"))
	if err != nil || !st.ModTime().Equal(time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)) {
		t.Fatalf("mtime korunmadı %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("izin %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Join(got, "iç")); st.Mode().Perm() != 0o700 {
		t.Fatalf("klasör izni %v", st.Mode().Perm())
	}
	for _, p := range []string{".gizli", "salt-okunur.txt", strings.Repeat("u", 200) + ".txt", "boşluklu ad/Ödev Ğüşiöç", "iç/derin/b.bin"} {
		if _, err := os.Stat(filepath.Join(got, filepath.FromSlash(p))); err != nil {
			t.Errorf("eksik: %s", p)
		}
	}
}

func TestSymlinkSkipped(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	write(t, filepath.Join(src, "a"), []byte("a"))
	outside := filepath.Join(tmp, "dışarı.txt")
	write(t, outside, []byte("x"))
	if err := os.Symlink(outside, filepath.Join(src, "bağ")); err != nil {
		t.Skip("symlink yok")
	}
	if err := os.Symlink(tmp, filepath.Join(src, "klasörbağ")); err != nil {
		t.Skip("symlink yok")
	}
	dest := filepath.Join(tmp, "out")
	os.Mkdir(dest, 0o755)
	got, err := ReadPayload(bytes.NewReader(pack(t, src)), dest)
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(got)
	if len(ents) != 1 || ents[0].Name() != "a" {
		t.Fatalf("beklenmeyen içerik: %v", ents)
	}
	// kök sembolik bağ: hata
	var b bytes.Buffer
	err = WritePayload(&b, filepath.Join(src, "bağ"))
	if err == nil {
		t.Fatal("kök symlink kabul edildi")
	}
	noLeak(t, err, tmp)
}

func TestMaliciousTar(t *testing.T) {
	cases := map[string][]tent{
		"dotdot":        {{name: "../kaçış", typ: tar.TypeReg, body: "x"}},
		"mutlak":        {{name: "/mutlak", typ: tar.TypeReg, body: "x"}},
		"ortada":        {{name: "a/../../b", typ: tar.TypeReg, body: "x"}},
		"ortada2":       {{name: "a/../b", typ: tar.TypeReg, body: "x"}},
		"surucu":        {{name: "C:\\x", typ: tar.TypeReg, body: "x"}},
		"surucu2":       {{name: "C:/x", typ: tar.TypeReg, body: "x"}},
		"ters":          {{name: "a\\b", typ: tar.TypeReg, body: "x"}},
		"bosdir":        {{name: "../", typ: tar.TypeDir}},
		"symlink":       {{name: "s", typ: tar.TypeSymlink, link: "/etc"}},
		"hardlink":      {{name: "h", typ: tar.TypeLink, link: "../x"}},
		"cift":          {{name: "d", typ: tar.TypeReg, body: "1"}, {name: "d", typ: tar.TypeReg, body: "2"}},
		"dosya-sonra-d": {{name: "d", typ: tar.TypeReg, body: "1"}, {name: "d/e", typ: tar.TypeReg, body: "2"}},
		"fifo":          {{name: "f", typ: tar.TypeFifo}},
	}
	for name, ents := range cases {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			dest := filepath.Join(tmp, "dest")
			os.Mkdir(dest, 0o755)
			pl := mkPayload(KindDir, "k", mkTar(t, ents...))
			_, err := ReadPayload(bytes.NewReader(pl), dest)
			if !errors.Is(err, ErrBadPayload) {
				t.Fatalf("beklenen ErrBadPayload, %v", err)
			}
			noLeak(t, err, tmp)
			top, _ := os.ReadDir(tmp)
			if len(top) != 1 {
				t.Fatalf("dest dışında öğe oluştu: %v", top)
			}
			in, _ := os.ReadDir(dest)
			if len(in) != 0 {
				t.Fatalf("yarım çıktı kaldı: %v", in)
			}
		})
	}
}

func TestBadNames(t *testing.T) {
	names := []string{".", "..", "a/b", "a\\b", "a:b", "", strings.Repeat("x", 1025), "\xff\xfe", "a\x00b"}
	for _, n := range names {
		tmp := t.TempDir()
		pl := mkPayload(KindFile, n, []byte("x"))
		if n == "" {
			pl = []byte{KindFile, 0, 0, 'x'}
		}
		_, err := ReadPayload(bytes.NewReader(pl), tmp)
		if !errors.Is(err, ErrBadPayload) {
			t.Errorf("%q: %v", n, err)
		}
		if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
			t.Errorf("%q: çıktı oluştu", n)
		}
		if ValidateName(n) == nil {
			t.Errorf("ValidateName(%q) kabul etti", n)
		}
	}
	for _, n := range []string{"a", "Ödev Ğüşiöç", ".gizli", "a..b", strings.Repeat("x", 1024)} {
		if err := ValidateName(n); err != nil {
			t.Errorf("%q reddedildi", n)
		}
	}
	// bilinmeyen tür
	if _, err := ReadPayload(bytes.NewReader(mkPayload(9, "a", nil)), t.TempDir()); !errors.Is(err, ErrBadPayload) {
		t.Error("tür 9")
	}
	// boş / kısa
	for _, b := range [][]byte{nil, {KindFile}, {KindFile, 0, 5, 'a'}} {
		if _, err := ReadPayload(bytes.NewReader(b), t.TempDir()); !errors.Is(err, ErrBadPayload) {
			t.Errorf("kısa payload: %v", err)
		}
	}
}

func TestTruncated(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	write(t, filepath.Join(src, "a"), bytes.Repeat([]byte{1}, 50000))
	write(t, filepath.Join(src, "b"), bytes.Repeat([]byte{2}, 50000))
	pl := pack(t, src)
	dest := filepath.Join(tmp, "out")
	os.Mkdir(dest, 0o755)
	_, err := ReadPayload(bytes.NewReader(pl[:len(pl)/2]), dest)
	if !errors.Is(err, ErrBadPayload) {
		t.Fatalf("beklenen ErrBadPayload, %v", err)
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatal("yarım çıktı silinmedi")
	}
	// tek dosyada başlık kesik
	_, err = ReadPayload(bytes.NewReader(pl[:5]), dest)
	if !errors.Is(err, ErrBadPayload) {
		t.Fatal(err)
	}
}

var errCustom = errors.New("özel şifre çözme hatası")

type failAfter struct {
	r io.Reader
	n int
}

func (f *failAfter) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errCustom
	}
	if len(p) > f.n {
		p = p[:f.n]
	}
	n, err := f.r.Read(p)
	f.n -= n
	return n, err
}

func TestUnderlyingErrorPreserved(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	write(t, filepath.Join(src, "a"), bytes.Repeat([]byte{1}, 100000))
	pl := pack(t, src)
	file := filepath.Join(tmp, "f")
	write(t, file, bytes.Repeat([]byte{1}, 100000))
	fpl := pack(t, file)
	for _, c := range []struct {
		pl []byte
		n  int
	}{{pl, 0}, {pl, 2}, {pl, 10}, {pl, 700}, {pl, 60000}, {fpl, 5}, {fpl, 50000}} {
		dest := t.TempDir()
		_, err := ReadPayload(&failAfter{bytes.NewReader(c.pl), c.n}, dest)
		if !errors.Is(err, errCustom) {
			t.Errorf("n=%d: hata kayboldu: %v", c.n, err)
		}
		if ents, _ := os.ReadDir(dest); len(ents) != 0 {
			t.Errorf("n=%d: çıktı kaldı", c.n)
		}
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errCustom }

func TestWriterErrorPreserved(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	write(t, filepath.Join(src, "a"), []byte("x"))
	if err := WritePayload(errWriter{}, src); !errors.Is(err, errCustom) {
		t.Fatal(err)
	}
	if err := WritePayload(errWriter{}, filepath.Join(src, "a")); !errors.Is(err, errCustom) {
		t.Fatal(err)
	}
}

func TestTreeDigest(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	buildTree(t, src)
	d0, err := TreeDigest(src)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := TreeDigest(src)
	if again != d0 {
		t.Fatal("deterministik değil")
	}
	// mtime
	now := time.Now()
	os.Chtimes(filepath.Join(src, "a.txt"), now, now)
	os.Chtimes(filepath.Join(src, "iç"), now, now)
	if d, _ := TreeDigest(src); d != d0 {
		t.Fatal("mtime özeti değiştirdi")
	}
	// izin
	os.Chmod(filepath.Join(src, "a.txt"), 0o400)
	if d, _ := TreeDigest(src); d != d0 {
		t.Fatal("izin özeti değiştirdi")
	}
	os.Chmod(filepath.Join(src, "a.txt"), 0o644)
	// içerik
	write(t, filepath.Join(src, "a.txt"), []byte("merhabA"))
	d1, _ := TreeDigest(src)
	if d1 == d0 {
		t.Fatal("içerik değişti, özet değişmedi")
	}
	write(t, filepath.Join(src, "a.txt"), []byte("merhaba"))
	if d, _ := TreeDigest(src); d != d0 {
		t.Fatal("geri alınca eşit olmalı")
	}
	// boş klasör ekle
	os.Mkdir(filepath.Join(src, "yeni"), 0o755)
	d2, _ := TreeDigest(src)
	if d2 == d0 {
		t.Fatal("boş klasör özeti değiştirmedi")
	}
	os.Remove(filepath.Join(src, "yeni"))
	// yeniden adlandır
	os.Rename(filepath.Join(src, "a.txt"), filepath.Join(src, "b.txt"))
	if d, _ := TreeDigest(src); d == d0 {
		t.Fatal("yeniden adlandırma özeti değiştirmedi")
	}
	// dosya ↔ boş klasör aynı ad
	f1 := filepath.Join(tmp, "f1")
	write(t, filepath.Join(f1, "x"), nil)
	f2 := filepath.Join(tmp, "f2")
	os.MkdirAll(filepath.Join(f2, "x"), 0o755)
	da, _ := TreeDigest(f1)
	db, _ := TreeDigest(f2)
	if da == db {
		t.Fatal("tür özete girmiyor")
	}
	// yok
	_, err = TreeDigest(filepath.Join(tmp, "yok"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	noLeak(t, err, tmp)
}

func TestErrorsHidePaths(t *testing.T) {
	tmp := t.TempDir()
	missing := filepath.Join(tmp, "hiç-yok-dosya")
	var b bytes.Buffer
	err := WritePayload(&b, missing)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ErrNotExist bekleniyordu: %v", err)
	}
	noLeak(t, err, tmp)
	if strings.Contains(err.Error(), "hiç-yok") {
		t.Fatal("ad sızdı")
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		t.Fatal("PathError hâlâ zincirde")
	}
	// hedef klasör yok
	pl := mkPayload(KindFile, "gizliad", []byte("x"))
	_, err = ReadPayload(bytes.NewReader(pl), missing)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%v", err)
	}
	noLeak(t, err, tmp)
	// hedef zaten var
	write(t, filepath.Join(tmp, "gizliad"), nil)
	_, err = ReadPayload(bytes.NewReader(pl), tmp)
	if !errors.Is(err, fs.ErrExist) || strings.Contains(err.Error(), "gizliad") {
		t.Fatalf("%v", err)
	}
	noLeak(t, err, tmp)
	// desteklenmeyen ad kaynağı
	bad := filepath.Join(tmp, "a:b")
	write(t, bad, nil)
	err = WritePayload(&b, bad)
	if err != nil && strings.Contains(err.Error(), "a:b") {
		t.Fatal("ad sızdı")
	}
}

func TestWriteRejectsUnrepresentableChildName(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "k")
	write(t, filepath.Join(src, "a:b"), []byte("x"))
	var b bytes.Buffer
	err := WritePayload(&b, src)
	if !errors.Is(err, ErrBadName) {
		t.Fatalf("ErrBadName bekleniyordu: %v", err)
	}
}
