package app

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"agj/internal/format"
	"agj/internal/pack"
	"agj/internal/workspace"
)

// session .agj'yi geçici klasöre açar, kullanıcıyı bekler, değişiklikleri geri
// şifreler ve geçici klasörü siler.
func (a *App) session(agjPath string) error {
	u, err := a.unlock(agjPath)
	if err != nil {
		return err
	}

	sig := a.signals
	if sig == nil {
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(ch)
		sig = ch
	}

	tempDir, err := workspace.NewTempDir()
	if err != nil {
		return err
	}
	item, err := a.extract(agjPath, u.FileKey, tempDir)
	if err != nil {
		if rmErr := workspace.RemoveTree(tempDir); rmErr != nil {
			a.Con.Println("Geçici klasör silinemedi; bir sonraki açılışta temizlenecek.")
		}
		return err
	}
	baseline, err := pack.TreeDigest(item)
	if err != nil {
		_ = workspace.RemoveTree(tempDir)
		return err
	}

	a.Con.Printf("Hazır. Klasör: %s\n", tempDir)
	a.Con.Println("Bitirmek için Enter, süreyi uzatmak için u yazıp Enter.")
	if a.afterReady != nil {
		a.afterReady(item)
	}

	a.waitUser(sig)
	a.finish(agjPath, tempDir, item, u, baseline)
	return nil
}

// extract payload'ı doğrulayarak tempDir altına açar; açılan öğenin yolunu döner.
func (a *App) extract(agjPath string, fileKey [32]byte, tempDir string) (string, error) {
	br, closer, err := openBody(agjPath, fileKey)
	if err != nil {
		return "", err
	}
	defer closer.Close()
	item, err := pack.ReadPayload(br, tempDir)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(io.Discard, br); err != nil { // gövdenin geri kalanı da doğrulanmalı
		return "", err
	}
	return item, nil
}

func until(t time.Time) time.Duration { return time.Until(t) }

// waitUser Enter / zaman aşımı / sinyal / EOF'a kadar bekler; "u" süreyi uzatır.
func (a *App) waitUser(sig <-chan os.Signal) {
	deadline := time.Now().Add(a.Timeout)
	warn := time.NewTimer(until(deadline.Add(-a.WarnBefore)))
	end := time.NewTimer(until(deadline))
	defer warn.Stop()
	defer end.Stop()
	lineCh := a.Con.LineAsync()
	for {
		select {
		case r := <-lineCh:
			if r.Err == nil && strings.EqualFold(strings.TrimSpace(r.Line), "u") {
				deadline = deadline.Add(a.Extend)
				warn.Reset(until(deadline.Add(-a.WarnBefore)))
				end.Reset(until(deadline))
				a.Con.Println("Süre uzatıldı.")
				lineCh = a.Con.LineAsync()
				continue
			}
			return
		case <-warn.C:
			a.Con.Println("Süre dolmak üzere: 1 dakika. Uzatmak için u yazıp Enter.")
		case <-end.C:
			a.Con.Println("Süre doldu.")
			return
		case <-sig:
			a.Con.Println("Kapatma isteği alındı.")
			return
		}
	}
}

// resave geçici klasördeki öğeyi aynı tuz/KEK, yeni dosya anahtarı ve güncel
// kurtarma anahtarıyla agjPath'in yerine şifreler.
func (a *App) resave(agjPath, item string, u *format.Unlocked) error {
	pub, err := a.currentPub()
	if err != nil || pub == nil {
		pub = nil
		a.Con.Println("Uyarı: kurtarma kutusu olmadan kaydedildi.")
	}
	fileKey, err := format.NewFileKey()
	if err != nil {
		return errors.New("Rastgele sayı üretilemedi.")
	}
	h, err := buildHeader(u.Header.Salt, u.KEK, fileKey, pub)
	if err != nil {
		return err
	}
	return sealNew(agjPath, h, u.KEK, fileKey, func(w io.Writer) error {
		return pack.WritePayload(w, item)
	})
}

func isGiveUp(line string) bool {
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "vazgeç", "vazgec":
		return true
	}
	return false
}

// waitRetry RetryEvery kadar bekler. allowAbandon ise kullanıcı "vazgeç" yazıp
// ardından "evet" derse true döner.
func (a *App) waitRetry(allowAbandon bool) bool {
	t := time.NewTimer(a.RetryEvery)
	defer t.Stop()
	lineCh := a.Con.LineAsync()
	for {
		select {
		case <-t.C:
			return false
		case r := <-lineCh:
			if r.Err != nil {
				lineCh = nil // girdi kapalı: yalnızca zamanlayıcıyı bekle
				continue
			}
			if allowAbandon && isGiveUp(r.Line) {
				if ok, _ := a.Con.ConfirmWord("Değişiklikler kaybolacak. Silmek için evet yazın: ", "evet"); ok {
					return true
				}
			}
			lineCh = a.Con.LineAsync()
		}
	}
}

// finish değişiklikleri kaydeder ve geçici klasörü siler. Düz dosya silinene
// (ya da kullanıcı değişikliklerden vazgeçene) kadar geri dönmez.
func (a *App) finish(agjPath, tempDir, item string, u *format.Unlocked, saved [32]byte) {
	abandoned := false
	removalTried := false
	for {
		// Silme denemesi yarım kalmış olabilir: klasör öğesinde artık ağaç eksik
		// olabileceğinden yeniden şifreleme yalnızca öğe hâlâ bütün bir dosyaysa yapılır.
		canSave := !abandoned
		if removalTried {
			st, err := os.Lstat(item)
			canSave = canSave && err == nil && st.Mode().IsRegular()
		}
		if canSave {
			cur, derr := pack.TreeDigest(item)
			var err error
			unreadable := derr != nil
			err = derr
			if err == nil && cur != saved {
				if err = a.resave(agjPath, item, u); err == nil {
					saved = cur
					a.Con.Println("Değişiklikler şifrelenerek kaydedildi.")
				}
			}
			if err != nil {
				if unreadable {
					a.Con.Printf("Geçici dosya okunamadı: %s %s sonra tekrar denenecek. Vazgeçmek için \"vazgeç\" yazın.\n",
						userMsg(err), a.RetryEvery)
				} else {
					a.Con.Printf("Değişiklikler kaydedilemedi: %s USB'yi takın; %s sonra tekrar denenecek. Vazgeçmek için \"vazgeç\" yazın.\n",
						userMsg(err), a.RetryEvery)
				}
				if a.waitRetry(true) {
					abandoned = true
				}
				continue
			}
		}

		// Ön kontrol: kullanımda dosya varsa hiçbir şey silinmez (ağaç bütün kalır).
		if busy, _ := a.findInUse(tempDir); busy {
			a.Con.Printf("Dosya başka bir programda açık. Lütfen kapatın; %s sonra tekrar denenecek.\n", a.RetryEvery)
			a.waitRetry(false)
			continue
		}

		removalTried = true
		err := workspace.RemoveTree(tempDir)
		if err == nil {
			a.Con.Println("Geçici dosyalar silindi.")
			return
		}
		if workspace.IsInUse(err) {
			a.Con.Printf("Dosya başka bir programda açık. Lütfen kapatın; %s sonra tekrar denenecek.\n", a.RetryEvery)
		} else {
			a.Con.Printf("Geçici dosyalar silinemedi: %s %s sonra tekrar denenecek.\n", userMsg(err), a.RetryEvery)
		}
		a.waitRetry(false)
	}
}

func (a *App) findInUse(dir string) (bool, error) {
	if a.inUse != nil {
		return a.inUse(dir)
	}
	return workspace.FindInUse(dir)
}
