package workspace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func setTmp(t *testing.T) string {
	d := t.TempDir()
	t.Setenv("TMPDIR", d)
	t.Setenv("TMP", d)
	t.Setenv("TEMP", d)
	return d
}

func TestNewTempDir(t *testing.T) {
	root := setTmp(t)
	p, err := NewTempDir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != root {
		t.Fatalf("yanlış konum: %s", p)
	}
	if !regexp.MustCompile(`^agj-[0-9a-f]{16}$`).MatchString(filepath.Base(p)) {
		t.Fatalf("desen uymuyor: %s", p)
	}
	st, err := os.Stat(p)
	if err != nil || !st.IsDir() {
		t.Fatal("klasör yok")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Fatalf("izin %v", st.Mode().Perm())
	}
	p2, _ := NewTempDir()
	if p2 == p {
		t.Fatal("aynı ad")
	}
}

func TestCleanupLeftovers(t *testing.T) {
	root := setTmp(t)
	good1 := filepath.Join(root, "agj-0123456789abcdef")
	good2 := filepath.Join(root, "agj-fedcba9876543210")
	for _, d := range []string{good1, good2, filepath.Join(root, "agj-xyz"),
		filepath.Join(root, "agj-0123456789abcde"), filepath.Join(root, "baska"),
		filepath.Join(root, "agj-0123456789ABCDEF"), filepath.Join(root, "agj-0123456789abcdef0")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(good1, "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "agj-aaaaaaaaaaaaaaaa")
	if err := os.WriteFile(file, []byte("d"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, removed := CleanupLeftovers()
	if found != 2 || removed != 2 {
		t.Fatalf("found=%d removed=%d", found, removed)
	}
	for _, p := range []string{good1, good2} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("silinmeliydi: %s", p)
		}
	}
	for _, n := range []string{"agj-xyz", "agj-0123456789abcde", "baska", "agj-0123456789ABCDEF", "agj-0123456789abcdef0", "agj-aaaaaaaaaaaaaaaa"} {
		if _, err := os.Stat(filepath.Join(root, n)); err != nil {
			t.Fatalf("silinmemeliydi: %s", n)
		}
	}
}

func TestRemoveTreeReadOnly(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "t")
	sub := filepath.Join(tree, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(sub, "ro.txt")
	if err := os.WriteFile(f, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(tree); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tree); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("ağaç silinmedi")
	}
	if err := RemoveTree(filepath.Join(root, "yok")); err != nil {
		t.Fatalf("olmayan yol hata vermemeli: %v", err)
	}
}

func TestUniqueName(t *testing.T) {
	d := t.TempDir()
	re := regexp.MustCompile(`^[0-9a-f]{8}\.agj$`)
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		p, err := UniqueName(d, ".agj")
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(p) != d || !re.MatchString(filepath.Base(p)) {
			t.Fatalf("kötü ad: %s", p)
		}
		if _, err := os.Stat(p); err == nil {
			t.Fatal("var olan ad")
		}
		seen[p] = true
	}
	if len(seen) < 2 {
		t.Fatal("rastgele değil")
	}
}

func TestExeDir(t *testing.T) {
	d, err := ExeDir()
	if err != nil || !filepath.IsAbs(d) {
		t.Fatalf("%q %v", d, err)
	}
}

func listDir(t *testing.T, d string) []string {
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	return n
}

func TestSideCommit(t *testing.T) {
	d := t.TempDir()
	final := filepath.Join(d, "out.agj")
	s, err := CreateSide(final)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(s.Path()) != d || !strings.HasSuffix(s.Path(), ".tmp") {
		t.Fatalf("yan dosya yolu: %s", s.Path())
	}
	if _, err := s.File().WriteString("içerik"); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	s.Abort() // etkisiz olmalı
	b, err := os.ReadFile(final)
	if err != nil || string(b) != "içerik" {
		t.Fatalf("%q %v", b, err)
	}
	if n := listDir(t, d); len(n) != 1 {
		t.Fatalf("artık var: %v", n)
	}
}

func TestSideCommitOverwrites(t *testing.T) {
	d := t.TempDir()
	final := filepath.Join(d, "out.agj")
	if err := os.WriteFile(final, []byte("eski"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := CreateSide(final)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.File().WriteString("yeni")
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(final)
	if string(b) != "yeni" || len(listDir(t, d)) != 1 {
		t.Fatalf("%q %v", b, listDir(t, d))
	}
}

func TestSideAbort(t *testing.T) {
	d := t.TempDir()
	s, err := CreateSide(filepath.Join(d, "out.agj"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.File().WriteString("x")
	s.Abort()
	s.Abort()
	if n := listDir(t, d); len(n) != 0 {
		t.Fatalf("kalan: %v", n)
	}
}

func TestErrorsHaveNoPath(t *testing.T) {
	d := t.TempDir()
	secret := filepath.Join(d, "gizli-klasor-adi", "out.agj")
	_, err := CreateSide(secret)
	if err == nil {
		t.Fatal("hata bekleniyordu")
	}
	if strings.Contains(err.Error(), "gizli-klasor-adi") || strings.Contains(err.Error(), d) {
		t.Fatalf("hata yol içeriyor: %v", err)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ErrNotExist tanınmalı: %v", err)
	}
}

func TestIsInUseNonWindows(t *testing.T) {
	if runtime.GOOS != "windows" && IsInUse(errors.New("x")) {
		t.Fatal("false olmalı")
	}
}
