package app

import (
	"errors"
	"io"

	"agj/internal/format"
	"agj/internal/recovery"
)

// setNewPassword yeni parolayı iki kez sorar ve path'in başlığını değiştirir:
// aynı dosya anahtarı, yeni tuz/KEK/parola kutusu, kurtarma kutusu aynen; gövde kopyalanır.
func (a *App) setNewPassword(path string, fileKey [32]byte, recoveryBox [format.RecoveryBoxSize]byte) error {
	pw, err := a.Con.ReadNewPassword()
	if err != nil {
		return err
	}
	defer wipe(pw)
	salt, kek, err := a.newKEK(pw)
	if err != nil {
		return err
	}
	pb, err := format.SealPasswordBox(kek, fileKey)
	if err != nil {
		return err
	}
	h := format.Header{Salt: salt, PasswordBox: pb, RecoveryBox: recoveryBox}
	return rewriteKeepBody(path, h, kek, fileKey)
}

// changePasswordQuick: hızlı parola değiştirme (gövdeye dokunulmaz).
func (a *App) changePasswordQuick(path string) error {
	u, err := a.unlock(path)
	if err != nil {
		return err
	}
	if err := a.setNewPassword(path, u.FileKey, u.Header.RecoveryBox); err != nil {
		return err
	}
	a.Con.Println("Parola değiştirildi.")
	return nil
}

// changePasswordFull: yeni dosya anahtarıyla tam yeniden şifreleme.
func (a *App) changePasswordFull(path string) error {
	pub, err := a.currentPub()
	if err != nil {
		if errors.Is(err, recovery.ErrBadPubFile) {
			return errors.New("Kurtarma anahtarı dosyası bozuk; işlem yapılmadı.")
		}
		return err
	}
	u, err := a.unlock(path)
	if err != nil {
		return err
	}
	if pub == nil {
		a.Con.Println("Uyarı: Kurtarma anahtarı kurulmamış; kurtarma kutusu rastgele olacak.")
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
	err = sealNew(path, h, kek, fileKey, func(w io.Writer) error {
		br, closer, err := openBody(path, u.FileKey)
		if err != nil {
			return err
		}
		defer closer.Close()
		_, err = io.Copy(w, br)
		return err
	})
	if err != nil {
		return err
	}
	a.Con.Println("Dosya yeni anahtarla yeniden şifrelendi ve parola değiştirildi.")
	return nil
}

// openWithRecovery: 12 kelimeyle dosya anahtarını açar, yeni parola belirler.
func (a *App) openWithRecovery(path string) error {
	copies, err := readHeaders(path)
	if err != nil {
		return err
	}
	var entropy [16]byte
	ok := false
	for try := 0; try < 3 && !ok; try++ {
		line, err := a.Con.ReadLine("12 kelimelik kurtarma cümlesini yazın: ")
		if err != nil {
			return err
		}
		entropy, err = recovery.ParseWords(line)
		if err != nil {
			a.Con.Println(err.Error())
			continue
		}
		ok = true
	}
	if !ok {
		return errors.New("Kurtarma cümlesi doğrulanamadı.")
	}
	priv, err := recovery.DeriveKeyPair(entropy)
	if err != nil {
		return err
	}
	fileKey, hdr, err := format.UnlockWithRecovery(copies, priv)
	if err != nil {
		return err
	}
	if err := a.setNewPassword(path, fileKey, hdr.RecoveryBox); err != nil {
		return err
	}
	a.Con.Println("Yeni parola ayarlandı.")
	return nil
}

// renewRecoveryBox: aynı tuz ve parola kutusu, güncel açık anahtarla yeni kurtarma kutusu.
func (a *App) renewRecoveryBox(path string) error {
	pub, err := a.currentPub()
	if err != nil {
		if errors.Is(err, recovery.ErrBadPubFile) {
			return errors.New("Kurtarma anahtarı dosyası bozuk; işlem yapılmadı.")
		}
		return err
	}
	if pub == nil {
		return errors.New("Kurtarma anahtarı kurulmamış; işlem yapılmadı.")
	}
	u, err := a.unlock(path)
	if err != nil {
		return err
	}
	rb, err := format.SealRecoveryBox(pub, u.FileKey)
	if err != nil {
		return err
	}
	h := format.Header{Salt: u.Header.Salt, PasswordBox: u.Header.PasswordBox, RecoveryBox: rb}
	if err := rewriteKeepBody(path, h, u.KEK, u.FileKey); err != nil {
		return err
	}
	a.Con.Println("Kurtarma kutusu yenilendi.")
	return nil
}
