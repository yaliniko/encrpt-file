package format

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"agj/internal/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// HeaderCopySize bir başlık kopyasının bayt boyutudur.
	HeaderCopySize = 192
	// HeaderSize iki kopyanın toplam boyutudur (gövde bu konumdan başlar).
	HeaderSize = 2 * HeaderCopySize
	// KeySize dosya anahtarı ve KEK boyutudur.
	KeySize = 32

	saltSize  = 16
	nonceSize = chacha20poly1305.NonceSizeX
	// PasswordBoxSize nonce(24) + anahtar(32) + etiket(16).
	PasswordBoxSize = 72
	// RecoveryBoxSize geçici_açık(32) + nonce(24) + anahtar(32) + etiket(16).
	RecoveryBoxSize = 104

	adPassword = "agj1-parola"
	adRecovery = "agj1-kurtarma"
)

// ErrOpen dosyanın açılamadığını belirten tek, belirsiz hatadır.
var ErrOpen = errors.New("Dosya açılamadı: parola yanlış ya da dosya bozuk.")

// argonIDKey testlerde türetme sayısını saymak için değiştirilebilir.
var argonIDKey = argon2.IDKey

// Header bir başlık kopyasıdır.
type Header struct {
	Salt        [16]byte
	PasswordBox [PasswordBoxSize]byte
	RecoveryBox [RecoveryBoxSize]byte
}

// Marshal 192 baytlık kopyayı üretir.
func (h Header) Marshal() []byte {
	b := make([]byte, 0, HeaderCopySize)
	b = append(b, h.Salt[:]...)
	b = append(b, h.PasswordBox[:]...)
	b = append(b, h.RecoveryBox[:]...)
	return b
}

func unmarshalHeader(b []byte) Header {
	var h Header
	copy(h.Salt[:], b[:saltSize])
	copy(h.PasswordBox[:], b[saltSize:saltSize+PasswordBoxSize])
	copy(h.RecoveryBox[:], b[saltSize+PasswordBoxSize:HeaderCopySize])
	return h
}

// WriteHeader aynı kopyayı iki kez yazar (384 bayt).
func WriteHeader(w io.Writer, h Header) error {
	b := h.Marshal()
	buf := make([]byte, 0, HeaderSize)
	buf = append(buf, b...)
	buf = append(buf, b...)
	_, err := w.Write(buf)
	return err
}

// ReadHeaders tam 384 bayt okur; eksikse ErrOpen döner.
func ReadHeaders(r io.Reader) ([2]Header, error) {
	var out [2]Header
	buf := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return out, ErrOpen
		}
		return out, err
	}
	out[0] = unmarshalHeader(buf[:HeaderCopySize])
	out[1] = unmarshalHeader(buf[HeaderCopySize:])
	return out, nil
}

// NewFileKey yeni rastgele dosya anahtarı üretir.
func NewFileKey() ([KeySize]byte, error) {
	var k [KeySize]byte
	_, err := io.ReadFull(rand.Reader, k[:])
	return k, err
}

// NewSalt yeni rastgele tuz üretir.
func NewSalt() ([16]byte, error) {
	var s [16]byte
	_, err := io.ReadFull(rand.Reader, s[:])
	return s, err
}

// DeriveKEK paroladan Argon2id ile KEK türetir.
func DeriveKEK(password []byte, salt [16]byte, p config.Argon2Params) []byte {
	return argonIDKey(password, salt[:], p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
}

// SealPasswordBox dosya anahtarını KEK ile kutular.
func SealPasswordBox(kek []byte, fileKey [KeySize]byte) ([PasswordBoxSize]byte, error) {
	var box [PasswordBoxSize]byte
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return box, err
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return box, err
	}
	out := append(nonce[:], make([]byte, 0, KeySize+aead.Overhead())...)
	out = aead.Seal(out, nonce[:], fileKey[:], []byte(adPassword))
	copy(box[:], out)
	return box, nil
}

// OpenPasswordBox parola kutusunu açar; başarısızlıkta ErrOpen.
func OpenPasswordBox(kek []byte, box [PasswordBoxSize]byte) ([KeySize]byte, error) {
	var key [KeySize]byte
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return key, ErrOpen
	}
	pt, err := aead.Open(nil, box[:nonceSize], box[nonceSize:], []byte(adPassword))
	if err != nil || len(pt) != KeySize {
		return key, ErrOpen
	}
	copy(key[:], pt)
	return key, nil
}

func recoveryKey(shared, ephPub, recipientPub []byte) ([]byte, error) {
	salt := make([]byte, 0, 64)
	salt = append(salt, ephPub...)
	salt = append(salt, recipientPub...)
	return hkdf.Key(sha256.New, shared, salt, "agj v1 kurtarma kutusu", 32)
}

// SealRecoveryBox kurtarma kutusunu üretir. recipientPub nil ise kutu rastgele baytlardır.
func SealRecoveryBox(recipientPub *[32]byte, fileKey [KeySize]byte) ([RecoveryBoxSize]byte, error) {
	var box [RecoveryBoxSize]byte
	if recipientPub == nil {
		_, err := io.ReadFull(rand.Reader, box[:])
		return box, err
	}
	pub, err := ecdh.X25519().NewPublicKey(recipientPub[:])
	if err != nil {
		return box, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return box, err
	}
	shared, err := eph.ECDH(pub) // tamamen sıfırsa hata verir
	if err != nil {
		return box, err
	}
	ephPub := eph.PublicKey().Bytes()
	ephPub[31] &= 0x7f
	rk, err := recoveryKey(shared, ephPub, recipientPub[:])
	if err != nil {
		return box, err
	}
	aead, err := chacha20poly1305.NewX(rk)
	if err != nil {
		return box, err
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return box, err
	}
	var rnd [1]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return box, err
	}
	out := make([]byte, 0, RecoveryBoxSize)
	pubOut := append([]byte(nil), ephPub...)
	pubOut[31] |= rnd[0] & 0x80
	out = append(out, pubOut...)
	out = append(out, nonce[:]...)
	out = aead.Seal(out, nonce[:], fileKey[:], []byte(adRecovery))
	copy(box[:], out)
	return box, nil
}

// OpenRecoveryBox kurtarma kutusunu özel anahtarla açar; başarısızlıkta ErrOpen.
func OpenRecoveryBox(priv *ecdh.PrivateKey, box [RecoveryBoxSize]byte) ([KeySize]byte, error) {
	var key [KeySize]byte
	if priv == nil || priv.Curve() != ecdh.X25519() {
		return key, ErrOpen
	}
	ephPub := append([]byte(nil), box[:32]...)
	ephPub[31] &= 0x7f
	pub, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return key, ErrOpen
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return key, ErrOpen
	}
	rk, err := recoveryKey(shared, ephPub, priv.PublicKey().Bytes())
	if err != nil {
		return key, ErrOpen
	}
	aead, err := chacha20poly1305.NewX(rk)
	if err != nil {
		return key, ErrOpen
	}
	pt, err := aead.Open(nil, box[32:32+nonceSize], box[32+nonceSize:], []byte(adRecovery))
	if err != nil || len(pt) != KeySize {
		return key, ErrOpen
	}
	copy(key[:], pt)
	return key, nil
}

// Unlocked başarılı bir parola ile açmanın sonucudur.
type Unlocked struct {
	FileKey [KeySize]byte
	KEK     []byte
	Params  config.Argon2Params
	Header  Header
}

// UnlockWithPassword bilinen her ayar ve her farklı kopya için dener.
func UnlockWithPassword(copies [2]Header, password []byte, known []config.Argon2Params) (*Unlocked, error) {
	cands := distinctHeaders(copies)
	for _, p := range known {
		keks := map[[16]byte][]byte{}
		for _, h := range cands {
			kek, ok := keks[h.Salt]
			if !ok {
				kek = DeriveKEK(password, h.Salt, p)
				keks[h.Salt] = kek
			}
			fk, err := OpenPasswordBox(kek, h.PasswordBox)
			if err == nil {
				return &Unlocked{FileKey: fk, KEK: kek, Params: p, Header: h}, nil
			}
		}
	}
	return nil, ErrOpen
}

// UnlockWithRecovery kurtarma özel anahtarıyla dosya anahtarını açar.
func UnlockWithRecovery(copies [2]Header, priv *ecdh.PrivateKey) (fileKey [KeySize]byte, opened Header, err error) {
	for _, h := range distinctHeaders(copies) {
		fk, e := OpenRecoveryBox(priv, h.RecoveryBox)
		if e == nil {
			return fk, h, nil
		}
	}
	return fileKey, opened, ErrOpen
}

func distinctHeaders(c [2]Header) []Header {
	if c[0] == c[1] {
		return []Header{c[0]}
	}
	return []Header{c[0], c[1]}
}
