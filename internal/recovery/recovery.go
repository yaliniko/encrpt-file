package recovery

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"agj/internal/config"
)

//go:embed english.txt
var wordListRaw []byte

var (
	// ErrChecksum sağlama toplamı tutmadığında döner.
	ErrChecksum = errors.New("Kelimelerden biri yanlış yazılmış.")
	// ErrWordCount kelime sayısı 12 değilse döner.
	ErrWordCount = errors.New("12 kelime girilmeli.")
	// ErrNoPubFile kurtarma.pub yoksa döner.
	ErrNoPubFile = errors.New("Kurtarma anahtarı dosyası yok.")
	// ErrBadPubFile kurtarma.pub biçimi bozuksa döner.
	ErrBadPubFile = errors.New("Kurtarma anahtarı dosyası bozuk.")
)

// UnknownWordError listede olmayan kelimeyi bildirir (Index 1 tabanlıdır).
type UnknownWordError struct{ Index int }

func (e *UnknownWordError) Error() string {
	return fmt.Sprintf("%d. kelime listede yok.", e.Index)
}

const pubPrefix = "agj-kurtarma-1 "

var (
	words    []string
	wordIdx  map[string]int
	hkdfInfo = "agj v1 kurtarma x25519"
)

func init() {
	text := strings.TrimSuffix(string(wordListRaw), "\n")
	lines := strings.Split(text, "\n")
	if len(lines) != 2048 {
		panic("recovery: gömülü kelime listesi bozuk (satır sayısı)")
	}
	wordIdx = make(map[string]int, 2048)
	for i, l := range lines {
		l = strings.TrimSuffix(l, "\r")
		if l == "" || (i > 0 && lines[i-1] >= l) {
			panic("recovery: gömülü kelime listesi bozuk (boş ya da sırasız satır)")
		}
		lines[i] = l
		wordIdx[l] = i
	}
	words = lines
}

// NewEntropy 128 bit rastgele entropi üretir.
func NewEntropy() ([16]byte, error) {
	var e [16]byte
	if _, err := rand.Read(e[:]); err != nil {
		return e, errors.New("Rastgele sayı üretilemedi.")
	}
	return e, nil
}

// EntropyToWords entropiyi 12 BIP39 kelimesine çevirir.
func EntropyToWords(e [16]byte) []string {
	sum := sha256.Sum256(e[:])
	// 132 bit: 128 entropi + 4 sağlama
	var bits [17]byte
	copy(bits[:16], e[:])
	bits[16] = sum[0] & 0xF0
	out := make([]string, 12)
	for i := range out {
		v := 0
		for b := 0; b < 11; b++ {
			pos := i*11 + b
			v = v<<1 | int(bits[pos/8]>>(7-uint(pos%8))&1)
		}
		out[i] = words[v]
	}
	return out
}

var turkishI = strings.NewReplacer("İ", "i", "I", "i", "ı", "i")

// ParseWords kelimeleri okuyup entropiyi döndürür.
func ParseWords(input string) ([16]byte, error) {
	var e [16]byte
	// Türkçe klavye: 'İ', 'I', 'ı' hepsi 'i' sayılır (liste yalnızca ASCII a-z).
	fields := strings.Fields(strings.ToLower(turkishI.Replace(input)))
	if len(fields) != 12 {
		return e, ErrWordCount
	}
	var bits [17]byte
	for i, w := range fields {
		v, ok := wordIdx[w]
		if !ok {
			return e, &UnknownWordError{Index: i + 1}
		}
		for b := 0; b < 11; b++ {
			if v>>(10-uint(b))&1 == 1 {
				pos := i*11 + b
				bits[pos/8] |= 1 << (7 - uint(pos%8))
			}
		}
	}
	copy(e[:], bits[:16])
	sum := sha256.Sum256(e[:])
	if bits[16]&0xF0 != sum[0]&0xF0 {
		return [16]byte{}, ErrChecksum
	}
	return e, nil
}

// DeriveKeyPair entropiden X25519 anahtar çifti türetir.
func DeriveKeyPair(entropy [16]byte) (*ecdh.PrivateKey, error) {
	k, err := hkdf.Key(sha256.New, entropy[:], nil, hkdfInfo, 32)
	if err != nil {
		return nil, errors.New("Anahtar türetilemedi.")
	}
	priv, err := ecdh.X25519().NewPrivateKey(k)
	if err != nil {
		return nil, errors.New("Anahtar türetilemedi.")
	}
	return priv, nil
}

// PublicBytes açık anahtar baytlarını verir.
func PublicBytes(priv *ecdh.PrivateKey) [32]byte {
	var p [32]byte
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

// Fingerprint "1A2B-3C4D-5E6F-7A8B" biçiminde parmak izi verir.
func Fingerprint(pub [32]byte) string {
	sum := sha256.Sum256(pub[:])
	h := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

// FormatPubFile kurtarma.pub içeriğini üretir.
func FormatPubFile(pub [32]byte) []byte {
	return []byte(pubPrefix + hex.EncodeToString(pub[:]) + "\n")
}

// ParsePubFile kurtarma.pub içeriğini çözer.
func ParsePubFile(data []byte) ([32]byte, error) {
	var pub [32]byte
	s := string(data)
	if t, ok := strings.CutSuffix(s, "\r\n"); ok {
		s = t
	} else if t, ok := strings.CutSuffix(s, "\n"); ok {
		s = t
	} else {
		return pub, ErrBadPubFile
	}
	h, ok := strings.CutPrefix(s, pubPrefix)
	if !ok || len(h) != 64 {
		return pub, ErrBadPubFile
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return pub, ErrBadPubFile
		}
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return pub, ErrBadPubFile
	}
	copy(pub[:], b)
	return pub, nil
}

// LoadPub dir/kurtarma.pub dosyasını okur; yoksa (nil, ErrNoPubFile).
func LoadPub(dir string) (*[32]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, config.RecoveryPubFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoPubFile
		}
		return nil, errors.New("Kurtarma anahtarı dosyası okunamadı.")
	}
	pub, err := ParsePubFile(data)
	if err != nil {
		return nil, err
	}
	return &pub, nil
}

// SavePub kurtarma.pub dosyasını atomik olarak yazar.
func SavePub(dir string, pub [32]byte) error {
	fail := errors.New("Kurtarma anahtarı dosyası yazılamadı.")
	f, err := os.CreateTemp(dir, "kurtarma-*.tmp")
	if err != nil {
		return fail
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(FormatPubFile(pub)); err != nil {
		return fail
	}
	if err := f.Sync(); err != nil {
		return fail
	}
	if err := f.Close(); err != nil {
		return fail
	}
	if err := os.Rename(tmp, filepath.Join(dir, config.RecoveryPubFile)); err != nil {
		return fail
	}
	ok = true
	return nil
}

// RandomIndexes 0..n-1 arasından k farklı indeksi sıralı döndürür.
func RandomIndexes(n, k int) ([]int, error) {
	if k < 0 || n < 0 || k > n {
		return nil, errors.New("Geçersiz indeks isteği.")
	}
	seen := make(map[int]bool, k)
	out := make([]int, 0, k)
	for len(out) < k {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			return nil, errors.New("Rastgele sayı üretilemedi.")
		}
		i := int(v.Int64())
		if !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out, nil
}
