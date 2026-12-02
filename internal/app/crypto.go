package app

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"agj/internal/format"
	"agj/internal/recovery"
	"agj/internal/workspace"
)

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// currentPub kurtarma.pub'u okur: yoksa (nil, nil); bozuk/okunamıyorsa hata.
func (a *App) currentPub() (*[32]byte, error) {
	pub, err := recovery.LoadPub(a.ExeDir)
	if errors.Is(err, recovery.ErrNoPubFile) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// newKEK yeni tuz ve KEK üretir (Argon[0]).
func (a *App) newKEK(pw []byte) (salt [16]byte, kek []byte, err error) {
	salt, err = format.NewSalt()
	if err != nil {
		return salt, nil, errors.New("Rastgele sayı üretilemedi.")
	}
	a.Con.Println("Anahtar hazırlanıyor...")
	return salt, format.DeriveKEK(pw, salt, a.Argon[0]), nil
}

// buildHeader parola kutusu ve kurtarma kutusuyla yeni başlık üretir.
func buildHeader(salt [16]byte, kek []byte, fileKey [32]byte, pub *[32]byte) (format.Header, error) {
	pb, err := format.SealPasswordBox(kek, fileKey)
	if err != nil {
		return format.Header{}, err
	}
	rb, err := format.SealRecoveryBox(pub, fileKey)
	if err != nil {
		return format.Header{}, err
	}
	return format.Header{Salt: salt, PasswordBox: pb, RecoveryBox: rb}, nil
}

func bodyDigest(r io.Reader, fileKey [32]byte) ([32]byte, error) {
	var sum [32]byte
	br, err := format.NewBodyReader(r, fileKey)
	if err != nil {
		return sum, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, br); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// verifyAgj path'i ayrı bir tutamaçla baştan sona doğrular: iki başlık kopyası
// beklenenle aynı, her ikisinde parola kutusu KEK ile fileKey'i veriyor, gövde
// sonuna kadar çözülüyor ve (verilmişse) düz metin özeti eşleşiyor.
// Argon2 çalıştırılmaz.
func verifyAgj(path string, want format.Header, kek []byte, fileKey [32]byte, wantSHA *[32]byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hs, err := format.ReadHeaders(f)
	if err != nil {
		return errVerify
	}
	for _, h := range hs {
		if h != want {
			return errVerify
		}
		got, err := format.OpenPasswordBox(kek, h.PasswordBox)
		if err != nil || got != fileKey {
			return errVerify
		}
	}
	sum, err := bodyDigest(f, fileKey)
	if err != nil {
		return errVerify
	}
	if wantSHA != nil && sum != *wantSHA {
		return errVerify
	}
	return nil
}

// sealNew target'ın yerine yeni bir .agj yazar: yan dosya + başlık + gövde
// (plain düz metni verir) + fsync + doğrulama + yeniden adlandırma.
// Hata olursa yan dosya silinir; hedefe dokunulmaz.
func sealNew(target string, h format.Header, kek []byte, fileKey [32]byte, plain func(io.Writer) error) (err error) {
	side, err := workspace.CreateSide(target)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			side.Abort()
		}
	}()
	f := side.File()
	if err = format.WriteHeader(f, h); err != nil {
		return err
	}
	bw, err := format.NewBodyWriter(f, fileKey)
	if err != nil {
		return err
	}
	hash := sha256.New()
	if err = plain(io.MultiWriter(bw, hash)); err != nil {
		return err
	}
	if err = bw.Close(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	var want [32]byte
	copy(want[:], hash.Sum(nil))
	if err = verifyAgj(side.Path(), h, kek, fileKey, &want); err != nil {
		return err
	}
	return side.Commit()
}

// rewriteKeepBody path'in başlığını h ile değiştirir, gövde baytlarını aynen kopyalar.
// kek, h'deki parola kutusunu açan anahtardır (doğrulama için). Önce eski gövde
// fileKey ile doğrulanır; kopya sonrası düz metin özeti aynı olmalıdır.
func rewriteKeepBody(path string, h format.Header, kek []byte, fileKey [32]byte) (err error) {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	if _, err = src.Seek(format.HeaderSize, io.SeekStart); err != nil {
		return err
	}
	oldSum, err := bodyDigest(src, fileKey)
	if err != nil {
		return err
	}
	if _, err = src.Seek(format.HeaderSize, io.SeekStart); err != nil {
		return err
	}
	side, err := workspace.CreateSide(path)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			side.Abort()
		}
	}()
	f := side.File()
	if err = format.WriteHeader(f, h); err != nil {
		return err
	}
	if _, err = io.Copy(f, src); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = verifyAgj(side.Path(), h, kek, fileKey, &oldSum); err != nil {
		return err
	}
	src.Close() // Windows: yeniden adlandırmadan önce kaynak kapalı olmalı
	return side.Commit()
}

func readHeaders(path string) ([2]format.Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return [2]format.Header{}, err
	}
	defer f.Close()
	return format.ReadHeaders(f)
}

// unlock başlığı okur, parolayı sorar ve dosyayı açar.
func (a *App) unlock(path string) (*format.Unlocked, error) {
	copies, err := readHeaders(path)
	if err != nil {
		return nil, err
	}
	pw, err := a.Con.ReadPassword("Parola: ")
	if err != nil {
		return nil, err
	}
	defer wipe(pw)
	a.Con.Println("Parola kontrol ediliyor...")
	return format.UnlockWithPassword(copies, pw, a.Argon)
}

// openBody .agj'nin gövdesinden doğrulanmış düz metin okuyucusu verir.
func openBody(path string, fileKey [32]byte) (io.Reader, io.Closer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if _, err := f.Seek(format.HeaderSize, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	br, err := format.NewBodyReader(f, fileKey)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return br, f, nil
}
