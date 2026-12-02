package app

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agj/internal/config"
	"agj/internal/format"
	"agj/internal/recovery"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUserMsg(t *testing.T) {
	pe := func(e error) error { return &fs.PathError{Op: "open", Path: "/gizli/ad.txt", Err: e} }
	cases := []struct {
		err  error
		want string
	}{
		{pe(syscall.ENOENT), "Dosya bulunamadı."},
		{pe(syscall.EACCES), "İzin yok."},
		{pe(syscall.ENOSPC), "Disk dolu."},
		{&os.LinkError{Op: "rename", Old: "/a/b", New: "/c/d", Err: syscall.ENOSPC}, "Disk dolu."},
		{pe(syscall.EIO), "Dosya işlemi başarısız."},
		{format.ErrOpen, format.ErrOpen.Error()},
		{errors.New("başka"), "başka"},
	}
	for _, c := range cases {
		got := userMsg(c.err)
		if got != c.want || strings.Contains(got, "gizli") {
			t.Errorf("%v: %q", c.err, got)
		}
	}
}

func TestEncryptFileAndSessionUnchanged(t *testing.T) {
	e := newEnv(t)
	src := e.write("gizli-belge.txt", "merhaba dünya")
	code, out := e.run(runOpts{steps: []step{S("Çöz (c)", "s")}, pws: []string{"parola1", "parola1"}}, src)
	if code != 0 {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "gizli-belge")
	if !strings.Contains(out, "Kurtarma anahtarı kurulmamış") || !strings.Contains(out, "Anahtar hazırlanıyor...") {
		t.Error(out)
	}
	if _, err := os.Stat(src); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("orijinal silinmedi")
	}
	agj := e.agjIn(e.work)
	before := readFile(t, agj)

	var itemSeen, plain string
	code, out = e.run(runOpts{
		steps: []step{S("Hazır", "")}, pws: []string{"parola1"},
		afterReady: func(item string) { itemSeen = item; plain = string(readFile(t, item)) },
	}, agj)
	if code != 0 {
		t.Fatalf("kod %d: %s", code, out)
	}
	if plain != "merhaba dünya" || filepath.Base(itemSeen) != "gizli-belge.txt" {
		t.Errorf("içerik %q", plain)
	}
	e.noLeak(out, "gizli-belge")
	for _, w := range []string{"Parola kontrol ediliyor...", "Hazır. Klasör:", "Geçici dosyalar silindi.", "Kapatmak için Enter'a basın."} {
		if !strings.Contains(out, w) {
			t.Errorf("çıktıda %q yok", w)
		}
	}
	if strings.Contains(out, "Değişiklikler şifrelenerek") {
		t.Error("değişmediği halde yeniden şifrelendi")
	}
	if !bytes.Equal(before, readFile(t, agj)) {
		t.Error(".agj değişti")
	}
	e.tmpEmpty()
	if _, err := os.Stat(itemSeen); err == nil {
		t.Error("düz dosya kaldı")
	}
}

func TestEncryptDirAndModify(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.work, "Gizli Klasör ğüşiöç")
	e.write("Gizli Klasör ğüşiöç/içerik/alt klasör/dosya şifreli.txt", "eski")
	e.write("Gizli Klasör ğüşiöç/üst.txt", "üst")
	code, out := e.run(runOpts{pws: []string{"p", "p"}}, dir)
	if code != 0 {
		t.Fatalf("%s", out)
	}
	e.noLeak(out, "Gizli Klasör", "alt klasör", "dosya şifreli")
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("klasör silinmedi")
	}
	agj := e.agjIn(e.work)
	before := readFile(t, agj)

	rel := filepath.Join("içerik", "alt klasör", "dosya şifreli.txt")
	code, out = e.run(runOpts{
		steps: []step{S("Hazır", "")}, pws: []string{"p"},
		afterReady: func(item string) {
			if filepath.Base(item) != "Gizli Klasör ğüşiöç" {
				t.Errorf("ad: %s", filepath.Base(item))
			}
			if err := os.WriteFile(filepath.Join(item, rel), []byte("yeni içerik"), 0o600); err != nil {
				t.Error(err)
			}
		},
	}, agj)
	if code != 0 || !strings.Contains(out, "Değişiklikler şifrelenerek kaydedildi.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "Gizli Klasör", "alt klasör", "dosya şifreli")
	after := readFile(t, agj)
	if bytes.Equal(before, after) {
		t.Fatal(".agj değişmedi")
	}
	e.tmpEmpty()
	e.agjIn(e.work) // yan dosya kalmadı, tek .agj

	var got string
	code, out = e.run(runOpts{
		steps: []step{S("Hazır", "")}, pws: []string{"p"},
		afterReady: func(item string) { got = string(readFile(t, filepath.Join(item, rel))) },
	}, agj)
	if code != 0 || got != "yeni içerik" {
		t.Fatalf("kod %d got %q: %s", code, got, out)
	}
	if !bytes.Equal(after, readFile(t, agj)) {
		t.Error("değişmeyen oturumda .agj değişti")
	}
}

func TestWrongPassword(t *testing.T) {
	e := newEnv(t)
	agj := e.encryptFile(e.write("a.txt", "x"), "dogru")
	before := readFile(t, agj)
	code, out := e.run(runOpts{pws: []string{"yanlis"}}, agj)
	if code != 1 || !strings.Contains(out, format.ErrOpen.Error()) {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "a.txt")
	if strings.Contains(out, "Hazır.") {
		t.Error("hazır yazıldı")
	}
	if !bytes.Equal(before, readFile(t, agj)) {
		t.Error(".agj değişti")
	}
	e.tmpEmpty()
}

func TestTimeoutAndExtend(t *testing.T) {
	e := newEnv(t)
	agj := e.encryptFile(e.write("a.txt", "x"), "p")
	e.timeout, e.warn, e.ext = 500*time.Millisecond, 350*time.Millisecond, 400*time.Millisecond

	pr, pw := io.Pipe()
	defer pw.Close()
	out := &syncBuf{}
	a := e.newApp(runOpts{in: pr, pws: []string{"p"}}, out)
	done := make(chan int, 1)
	go func() { done <- a.Main([]string{agj}) }()
	waitFor := func(s string) {
		t.Helper()
		for i := 0; i < 3000; i++ {
			if strings.Contains(out.String(), s) {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatalf("%q görülmedi:\n%s", s, out.String())
	}
	waitFor("Süre dolmak üzere")
	if strings.Contains(out.String(), "Süre doldu") {
		t.Fatal("uyarıdan önce süre doldu")
	}
	if _, err := pw.Write([]byte("u\n")); err != nil {
		t.Fatal(err)
	}
	waitFor("Süre uzatıldı.")
	waitFor("Süre doldu.")
	waitFor("Geçici dosyalar silindi.")
	e.tmpEmpty()
	pw.Write([]byte("\n")) // "Kapatmak için Enter"
	if c := <-done; c != 0 {
		t.Fatalf("kod %d", c)
	}
	e.noLeak(out.String(), "a.txt")
}

func TestSignalFinishesAndSaves(t *testing.T) {
	e := newEnv(t)
	agj := e.encryptFile(e.write("a.txt", "x"), "p")
	before := readFile(t, agj)
	sig := make(chan os.Signal, 1)
	code, out := e.run(runOpts{
		steps: []step{S("Geçici dosyalar silindi.", "")}, pws: []string{"p"}, signals: sig,
		afterReady: func(item string) {
			os.WriteFile(item, []byte("değişti"), 0o600)
			sig <- syscall.SIGTERM
		},
	}, agj)
	if code != 0 || !strings.Contains(out, "Değişiklikler şifrelenerek kaydedildi.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.tmpEmpty()
	if bytes.Equal(before, readFile(t, agj)) || e.content(agj, "p") != "değişti" {
		t.Error("değişiklik kaydedilmedi")
	}
}

func TestResaveFailureKeepsPlainUntilGiveUp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root salt okunur klasörü yok sayar")
	}
	e := newEnv(t)
	usb := filepath.Join(e.work, "usb")
	agj := e.encryptFile(e.write("usb/a.txt", "x"), "p")
	before := readFile(t, agj)
	t.Cleanup(func() { os.Chmod(usb, 0o700) })

	tmpHadPlain := false
	code, out := e.run(runOpts{
		steps: []step{
			S("Hazır", ""),
			SF("Değişiklikler kaydedilemedi", 2, func(string) string { // ikinci deneme de başarısız oldu
				ents, _ := os.ReadDir(e.tmp)
				tmpHadPlain = len(ents) == 1
				return "vazgeç"
			}),
			S("Değişiklikler kaybolacak", "evet"),
		},
		pws: []string{"p"},
		afterReady: func(item string) {
			os.WriteFile(item, []byte("değişti"), 0o600)
			os.Chmod(usb, 0o500)
		},
	}, agj)
	if code != 0 {
		t.Fatalf("kod %d: %s", code, out)
	}
	if !tmpHadPlain {
		t.Error("kaydedilemezken geçici klasör silindi")
	}
	if !strings.Contains(out, "Değişiklikler kaydedilemedi: İzin yok.") {
		t.Errorf("mesaj: %s", out)
	}
	e.noLeak(out, "a.txt", "usb")
	e.tmpEmpty()
	os.Chmod(usb, 0o700)
	if !bytes.Equal(before, readFile(t, agj)) {
		t.Error(".agj değişti")
	}
}

func TestResaveRetrySucceeds(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root")
	}
	e := newEnv(t)
	usb := filepath.Join(e.work, "usb")
	agj := e.encryptFile(e.write("usb/a.txt", "x"), "p")
	t.Cleanup(func() { os.Chmod(usb, 0o700) })
	code, out := e.run(runOpts{
		steps: []step{
			S("Hazır", ""),
			SF("Değişiklikler kaydedilemedi", 1, func(string) string { os.Chmod(usb, 0o700); return "" }), // "USB takıldı"
		},
		pws: []string{"p"},
		afterReady: func(item string) {
			os.WriteFile(item, []byte("yeni"), 0o600)
			os.Chmod(usb, 0o500)
		},
	}, agj)
	if code != 0 || !strings.Contains(out, "Değişiklikler şifrelenerek kaydedildi.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.tmpEmpty()
	if e.content(agj, "p") != "yeni" {
		t.Error("içerik")
	}
}

func TestQuickPasswordChange(t *testing.T) {
	e := newEnv(t)
	e.makeKey(false)
	agj := e.encryptFile(e.write("a.txt", "içerik"), "eski")
	before := readFile(t, agj)
	code, out := e.run(runOpts{
		steps: []step{S("Seçiminiz", "2"), S("sürükleyip", agj), SN("Seçiminiz", 2, "0")},
		pws:   []string{"eski", "yeni", "yeni"},
	})
	if code != 0 || !strings.Contains(out, "Parola değiştirildi.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "a.txt")
	after := readFile(t, agj)
	if !bytes.Equal(before[format.HeaderSize:], after[format.HeaderSize:]) {
		t.Error("gövde değişti")
	}
	rbOff := format.HeaderCopySize - format.RecoveryBoxSize
	if !bytes.Equal(before[rbOff:format.HeaderCopySize], after[rbOff:format.HeaderCopySize]) {
		t.Error("kurtarma kutusu değişti")
	}
	if bytes.Equal(before[:format.HeaderSize], after[:format.HeaderSize]) {
		t.Error("başlık değişmedi")
	}
	if !bytes.Equal(after[:format.HeaderCopySize], after[format.HeaderCopySize:format.HeaderSize]) {
		t.Error("başlık kopyaları farklı")
	}
	if _, err := e.open(agj, "eski"); !errors.Is(err, format.ErrOpen) {
		t.Errorf("eski parola: %v", err)
	}
	if e.content(agj, "yeni") != "içerik" {
		t.Error("içerik")
	}
	e.agjIn(e.work)
}

func TestFullReencrypt(t *testing.T) {
	e := newEnv(t)
	e.makeKey(false)
	agj := e.encryptFile(e.write("a.txt", "içerik"), "eski")
	before := readFile(t, agj)
	code, out := e.run(runOpts{
		steps: []step{S("Seçiminiz", "3"), S("sürükleyip", agj), SN("Seçiminiz", 2, "0")},
		pws:   []string{"eski", "yeni", "yeni"},
	})
	if code != 0 {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "a.txt")
	after := readFile(t, agj)
	if bytes.Equal(before[format.HeaderSize:], after[format.HeaderSize:]) {
		t.Error("gövde aynı kaldı")
	}
	if _, err := e.open(agj, "eski"); !errors.Is(err, format.ErrOpen) {
		t.Errorf("eski parola: %v", err)
	}
	if e.content(agj, "yeni") != "içerik" {
		t.Error("içerik")
	}
	e.agjIn(e.work)
}

func TestKeyGenAndRecoveryOpen(t *testing.T) {
	e := newEnv(t)
	// Başarısız doğrulama: anahtar kaydedilmez.
	code, out := e.run(runOpts{steps: []step{S("Seçiminiz", "1"), S("kelime: ", "yanlis"), SN("Seçiminiz", 2, "0")}})
	if code != 0 || !strings.Contains(out, "Kelimeler eşleşmedi, anahtar kaydedilmedi.") {
		t.Fatalf("%s", out)
	}
	if _, err := os.Stat(filepath.Join(e.exe, config.RecoveryPubFile)); err == nil {
		t.Fatal("kurtarma.pub yazıldı")
	}

	words := e.makeKey(false)
	pubRaw := readFile(t, filepath.Join(e.exe, config.RecoveryPubFile))
	for _, w := range words {
		if len(w) > 3 && bytes.Contains(pubRaw, []byte(w)) {
			t.Errorf("kelime kurtarma.pub'da: %s", w)
		}
	}
	pub, err := recovery.LoadPub(e.exe)
	if err != nil {
		t.Fatal(err)
	}

	agj := e.encryptFile(e.write("a.txt", "kurtarılacak"), "unutulan")
	// Açılışta parmak izi gösterilir.
	_, out = e.run(runOpts{}, "bir", "iki")
	if !strings.Contains(out, recovery.Fingerprint(*pub)) {
		t.Errorf("parmak izi yok: %s", out)
	}

	code, out = e.run(runOpts{
		steps: []step{S("Seçiminiz", "4"), S("sürükleyip", agj), S("cümlesini", "  "+strings.ToUpper(strings.Join(words, "   "))+" "), SN("Seçiminiz", 2, "0")},
		pws:   []string{"yeniparola", "yeniparola"},
	})
	if code != 0 || !strings.Contains(out, "Yeni parola ayarlandı.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "a.txt")
	if _, err := e.open(agj, "unutulan"); !errors.Is(err, format.ErrOpen) {
		t.Error("eski parola hâlâ açıyor")
	}
	if e.content(agj, "yeniparola") != "kurtarılacak" {
		t.Error("içerik")
	}

	// Kötü kelimeler: 3 deneme sonra hata, dosya değişmez.
	before := readFile(t, agj)
	code, out = e.run(runOpts{
		steps: []step{S("Seçiminiz", "4"), S("sürükleyip", agj), S("cümlesini", "a b c"), SN("cümlesini", 2, "x"), SN("cümlesini", 3, "y"), SN("Seçiminiz", 2, "0")},
	})
	if !strings.Contains(out, "12 kelime girilmeli.") || !strings.Contains(out, "Kurtarma cümlesi doğrulanamadı.") || !bytes.Equal(before, readFile(t, agj)) {
		t.Fatalf("%s", out)
	}
	_ = code
}

func TestRenewRecoveryBox(t *testing.T) {
	e := newEnv(t)
	words1 := e.makeKey(false)
	agj := e.encryptFile(e.write("a.txt", "içerik"), "p")
	before := readFile(t, agj)
	words2 := e.makeKey(true)
	if strings.Join(words1, " ") == strings.Join(words2, " ") {
		t.Fatal("aynı anahtar")
	}
	code, out := e.run(runOpts{
		steps: []step{S("Seçiminiz", "5"), S("sürükleyip", agj), SN("Seçiminiz", 2, "0")},
		pws:   []string{"p"},
	})
	if code != 0 || !strings.Contains(out, "Kurtarma kutusu yenilendi.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	after := readFile(t, agj)
	if !bytes.Equal(before[format.HeaderSize:], after[format.HeaderSize:]) {
		t.Error("gövde değişti")
	}
	copies, err := readHeaders(agj)
	if err != nil {
		t.Fatal(err)
	}
	e1, _ := recovery.ParseWords(strings.Join(words1, " "))
	e2, _ := recovery.ParseWords(strings.Join(words2, " "))
	k1, _ := recovery.DeriveKeyPair(e1)
	k2, _ := recovery.DeriveKeyPair(e2)
	if _, _, err := format.UnlockWithRecovery(copies, k1); err == nil {
		t.Error("eski cümle hâlâ açıyor")
	}
	if _, _, err := format.UnlockWithRecovery(copies, k2); err != nil {
		t.Errorf("yeni cümle açmıyor: %v", err)
	}
	if e.content(agj, "p") != "içerik" {
		t.Error("parola/içerik")
	}
	// Anahtar yokken yenileme yapılmaz.
	os.Remove(filepath.Join(e.exe, config.RecoveryPubFile))
	code, out = e.run(runOpts{steps: []step{S("Seçiminiz", "5"), S("sürükleyip", agj), SN("Seçiminiz", 2, "0")}, pws: []string{"p"}})
	if !strings.Contains(out, "Kurtarma anahtarı kurulmamış; işlem yapılmadı.") || !bytes.Equal(after, readFile(t, agj)) {
		t.Fatalf("%s", out)
	}
}

func TestArgsAndMenuPaths(t *testing.T) {
	e := newEnv(t)
	a := e.write("a.txt", "a")
	b := e.write("b.txt", "b")
	os.Mkdir(filepath.Join(e.tmp, "agj-0123456789abcdef"), 0o700)
	code, out := e.run(runOpts{}, a, b)
	if code != 1 || !strings.Contains(out, "Tek seferde tek dosya ya da klasör bırakın.") ||
		!strings.Contains(out, "Kapatmak için Enter'a basın.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	if !strings.Contains(out, "Önceki oturumdan kalan 1 geçici klasör bulundu, 1 tanesi silindi.") {
		t.Errorf("artık mesajı: %s", out)
	}
	e.tmpEmpty()
	if string(readFile(t, a)) != "a" || string(readFile(t, b)) != "b" {
		t.Error("dosya değişti")
	}
	ents, _ := os.ReadDir(e.work)
	if len(ents) != 2 {
		t.Error("yeni dosya oluştu")
	}

	missing := filepath.Join(e.work, "yok-dosya.txt")
	code, out = e.run(runOpts{}, missing)
	if code != 1 || !strings.Contains(out, "Dosya bulunamadı.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "yok-dosya")

	// Menü: geçersiz yol .agj değil mesajı verir ve menüye döner.
	code, out = e.run(runOpts{steps: []step{S("Seçiminiz", "2"), S("sürükleyip", `"`+a+`"`), SN("Seçiminiz", 2, "0")}})
	if code != 0 || !strings.Contains(out, "Geçerli bir .agj dosyası değil.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.noLeak(out, "a.txt")
	// Menü EOF ile çıkar.
	if code, _ = e.run(runOpts{}); code != 0 {
		t.Error("EOF çıkışı")
	}
}

func TestBadPubBlocksEncryption(t *testing.T) {
	e := newEnv(t)
	src := e.write("a.txt", "a")
	os.WriteFile(filepath.Join(e.exe, config.RecoveryPubFile), []byte("çöp\n"), 0o600)
	code, out := e.run(runOpts{steps: []step{S("Çöz (c)", "s")}, pws: []string{"p", "p"}}, src)
	if code != 1 || !strings.Contains(out, "bozuk") {
		t.Fatalf("kod %d: %s", code, out)
	}
	if string(readFile(t, src)) != "a" {
		t.Error("kaynak değişti")
	}
	ents, _ := os.ReadDir(e.work)
	if len(ents) != 1 {
		t.Error("dosya üretildi")
	}
	e.noLeak(out, "a.txt")
}

func TestInUsePrecheckDir(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.work, "klasor")
	e.write("klasor/a.txt", "eski")
	if code, out := e.run(runOpts{pws: []string{"p", "p"}}, dir); code != 0 {
		t.Fatal(out)
	}
	agj := e.agjIn(e.work)
	calls := 0
	var item string
	out := &syncBuf{}
	a := e.newApp(runOpts{
		steps: []step{S("Hazır", "")}, pws: []string{"p"},
		afterReady: func(it string) { item = it },
	}, out)
	a.inUse = func(d string) (bool, error) {
		calls++
		if _, err := os.Stat(filepath.Join(item, "a.txt")); err != nil {
			t.Error("ön kontrolde ağaç bütün değil")
		}
		if calls == 2 { // kullanıcı bu arada kaydetti
			os.WriteFile(filepath.Join(item, "a.txt"), []byte("yeni"), 0o600)
		}
		return calls <= 2, nil
	}
	if code := a.Main([]string{agj}); code != 0 {
		t.Fatal(out.String())
	}
	o := out.String()
	if calls != 3 || strings.Count(o, "Dosya başka bir programda açık.") != 2 {
		t.Errorf("calls=%d:\n%s", calls, o)
	}
	if !strings.Contains(o, "Değişiklikler şifrelenerek kaydedildi.") || !strings.Contains(o, "Geçici dosyalar silindi.") {
		t.Error(o)
	}
	e.tmpEmpty()
	item2, err := e.open(agj, "p")
	if err != nil {
		t.Fatal(err)
	}
	if string(readFile(t, filepath.Join(item2, "a.txt"))) != "yeni" {
		t.Error("yeni içerik kaydedilmedi")
	}
}

func TestUnreadableTempFileMessage(t *testing.T) {
	e := newEnv(t)
	agj := e.encryptFile(e.write("a.txt", "x"), "p")
	before := readFile(t, agj)
	code, out := e.run(runOpts{
		steps:      []step{S("Hazır", ""), S("Geçici dosya okunamadı", "vazgeç"), S("Değişiklikler kaybolacak", "evet")},
		pws:        []string{"p"},
		afterReady: func(item string) { os.Remove(item) },
	}, agj)
	if code != 0 || strings.Contains(out, "USB'yi takın") || !strings.Contains(out, "Geçici dosya okunamadı: Dosya bulunamadı.") {
		t.Fatalf("kod %d: %s", code, out)
	}
	e.tmpEmpty()
	if !bytes.Equal(before, readFile(t, agj)) {
		t.Error(".agj değişti")
	}
}

func TestSelfEncryptionGuard(t *testing.T) {
	e := newEnv(t)
	os.WriteFile(filepath.Join(e.exe, "agj.exe"), []byte("exe"), 0o600)
	pubPath := filepath.Join(e.exe, config.RecoveryPubFile)
	os.WriteFile(pubPath, recovery.FormatPubFile([32]byte{1}), 0o600)
	snap := func() string {
		var sb strings.Builder
		filepath.WalkDir(e.base, func(p string, d fs.DirEntry, err error) error {
			sb.WriteString(p + "\n")
			if err == nil && d.Type().IsRegular() {
				sb.Write(readFile(t, p))
			}
			return nil
		})
		return sb.String()
	}
	before := snap()
	for _, target := range []string{e.exe, e.base, filepath.Join(e.exe, ".."), pubPath} {
		var steps []step
		if target == pubPath {
			steps = []step{S("Çöz (c)", "s")}
		}
		code, out := e.run(runOpts{steps: steps, pws: []string{"p", "p"}}, target)
		if code != 1 || !strings.Contains(out, "Aracın kendi klasörü ya da dosyaları şifrelenemez.") {
			t.Errorf("%s: kod %d: %s", target, code, out)
		}
	}
	if snap() != before {
		t.Error("bir şey değişti")
	}
	// ExeDir dışındaki kardeş klasör serbest.
	if a := (&App{ExeDir: e.exe}); a.isSelf(e.work) {
		t.Error("kardeş klasör engellendi")
	}
}
