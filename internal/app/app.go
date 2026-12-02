// Package app akışları barındırır: şifrele, çözme oturumu, parola değiştir
// (hızlı/tam), kurtarma ile aç, kurtarma kutusunu yenile, anahtar üret, menü (SPEC §6).
package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agj/internal/config"
	"agj/internal/console"
	"agj/internal/recovery"
	"agj/internal/workspace"
)

// App akışların bağımlılıklarını ve ayarlarını tutar.
type App struct {
	Con        *console.Console
	ExeDir     string                // kurtarma.pub'un klasörü
	Argon      []config.Argon2Params // açarken denenecekler; yeni şifrelemede Argon[0]
	Timeout    time.Duration
	WarnBefore time.Duration
	Extend     time.Duration
	RetryEvery time.Duration // kilitli dosya / başarısız yeniden şifreleme deneme aralığı

	afterReady func(dir string)           // yalnızca testler: "Hazır" yazıldıktan sonra çağrılır
	inUse      func(string) (bool, error) // testlerde FindInUse yerine enjekte edilir
	signals    <-chan os.Signal           // oturumda Ctrl+C / pencere kapatma; testte enjekte edilir
}

var errNotAgj = errors.New("Geçerli bir .agj dosyası değil.")

// Run gerçek bağımlılıklarla App kurar ve çalıştırır.
func Run(args []string) int {
	con := console.New()
	dir, err := workspace.ExeDir()
	if err != nil {
		con.Println(userMsg(err))
		con.ReadLine("Kapatmak için Enter'a basın.")
		return 1
	}
	a := &App{
		Con:        con,
		ExeDir:     dir,
		Argon:      config.KnownArgon2,
		Timeout:    config.TimeoutDuration,
		WarnBefore: config.WarnBefore,
		Extend:     config.ExtendDuration,
		RetryEvery: 3 * time.Second,
	}
	return a.Main(args)
}

// Main açılış bilgisini yazar, argümanlara göre çalışır ve her yoldan
// "Kapatmak için Enter" bekler. Başarıda 0, hatada 1 döner.
func (a *App) Main(args []string) int {
	code := a.run(args)
	a.Con.Println()
	_, _ = a.Con.ReadLine("Kapatmak için Enter'a basın.")
	return code
}

func (a *App) fail(err error) int {
	a.Con.Println(userMsg(err))
	return 1
}

func (a *App) run(args []string) int {
	a.startup()
	switch {
	case len(args) >= 2:
		a.Con.Println("Tek seferde tek dosya ya da klasör bırakın.")
		return 1
	case len(args) == 1:
		if err := a.handleArg(console.CleanPath(args[0])); err != nil {
			return a.fail(err)
		}
		return 0
	}
	a.menu()
	return 0
}

// startup açılış bilgilerini yazar ve artıkları temizler.
func (a *App) startup() {
	pub, err := recovery.LoadPub(a.ExeDir)
	switch {
	case err == nil:
		a.Con.Printf("Kurtarma anahtarı parmak izi: %s\n", recovery.Fingerprint(*pub))
	case errors.Is(err, recovery.ErrNoPubFile):
		a.Con.Println("Uyarı: Kurtarma anahtarı kurulmamış; şifrelenen dosyaların kurtarma kutusu olmaz.")
	default:
		a.Con.Println("!!! UYARI: Kurtarma anahtarı dosyası bozuk ya da okunamıyor. Şifreleme yapılmayacak; dosyayı onarın ya da yeniden üretin. !!!")
	}
	if found, removed := workspace.CleanupLeftovers(); found > 0 {
		a.Con.Printf("Önceki oturumdan kalan %d geçici klasör bulundu, %d tanesi silindi.\n", found, removed)
	}
}

func hasAgjExt(p string) bool {
	return strings.EqualFold(filepath.Ext(p), config.Extension)
}

// handleArg tek argümanı işler.
func (a *App) handleArg(p string) error {
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	switch {
	case st.IsDir():
		return a.encrypt(p)
	case !st.Mode().IsRegular():
		return errors.New("Yalnızca normal dosya ve klasör desteklenir.")
	case hasAgjExt(p):
		return a.session(p)
	}
	c, err := a.Con.Choose("Şifrele (s) / Çöz (c)? ", "sc")
	if err != nil {
		return err
	}
	if c == 's' {
		return a.encrypt(p)
	}
	return a.session(p)
}

// askAgjPath bir .agj dosyasının yolunu sorar.
func (a *App) askAgjPath() (string, error) {
	line, err := a.Con.ReadLine("Dosyayı bu pencereye sürükleyip Enter'a basın.\n> ")
	if err != nil {
		return "", err
	}
	p := console.CleanPath(line)
	if p == "" || !hasAgjExt(p) {
		return "", errNotAgj
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return "", errNotAgj
	}
	return p, nil
}

func (a *App) menu() {
	for {
		a.Con.Println()
		a.Con.Println("1) Kurtarma anahtarı üret")
		a.Con.Println("2) Parola değiştir (hızlı)")
		a.Con.Println("3) Parola değiştir (tam yeniden şifreleme)")
		a.Con.Println("4) Kurtarma cümlesiyle aç ve yeni parola belirle")
		a.Con.Println("5) Kurtarma kutusunu yenile")
		a.Con.Println("0) Çıkış")
		c, err := a.Con.Choose("Seçiminiz: ", "012345")
		if err != nil || c == '0' {
			return
		}
		var opErr error
		switch c {
		case '1':
			opErr = a.genKey()
		case '2':
			opErr = a.withAgj(a.changePasswordQuick)
		case '3':
			opErr = a.withAgj(a.changePasswordFull)
		case '4':
			opErr = a.withAgj(a.openWithRecovery)
		case '5':
			opErr = a.withAgj(a.renewRecoveryBox)
		}
		if opErr != nil {
			if errors.Is(opErr, io.EOF) {
				return
			}
			a.Con.Println(userMsg(opErr))
		}
	}
}

func (a *App) withAgj(fn func(path string) error) error {
	p, err := a.askAgjPath()
	if err != nil {
		return err
	}
	return fn(p)
}
