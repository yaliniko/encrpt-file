package recovery

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"agj/internal/config"
)

func TestWordListHash(t *testing.T) {
	sum := sha256.Sum256(wordListRaw)
	if got := hex.EncodeToString(sum[:]); got != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatalf("hash %s", got)
	}
	if len(words) != 2048 {
		t.Fatal("len")
	}
}

var vectors = []struct{ ent, words string }{
	{"00000000000000000000000000000000", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
	{"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "legal winner thank year wave sausage worth useful legal winner thank yellow"},
	{"80808080808080808080808080808080", "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
	{"ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
}

func ent(t *testing.T, h string) (e [16]byte) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		t.Fatal("hex")
	}
	copy(e[:], b)
	return
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		e := ent(t, v.ent)
		if got := strings.Join(EntropyToWords(e), " "); got != v.words {
			t.Errorf("%s: %s", v.ent, got)
		}
		back, err := ParseWords(v.words)
		if err != nil || back != e {
			t.Errorf("parse %s: %v", v.ent, err)
		}
	}
}

func TestRoundTripAndTolerance(t *testing.T) {
	for i := 0; i < 200; i++ {
		e, err := NewEntropy()
		if err != nil {
			t.Fatal(err)
		}
		w := EntropyToWords(e)
		got, err := ParseWords(strings.Join(w, " "))
		if err != nil || got != e {
			t.Fatal("roundtrip", err)
		}
	}
	e := ent(t, vectors[1].ent)
	in := "  \tLEGAL  Winner thank\nyear wave sausage\r\nworth useful legal winner thank YELLOW \n"
	got, err := ParseWords(in)
	if err != nil || got != e {
		t.Fatal(err)
	}
}

func TestWordCount(t *testing.T) {
	w := strings.Fields(vectors[0].words)
	for _, s := range []string{strings.Join(w[:11], " "), strings.Join(append(w, "abandon"), " "), ""} {
		if _, err := ParseWords(s); err != ErrWordCount {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestUnknownWord(t *testing.T) {
	w := strings.Fields(vectors[0].words)
	w[4] = "xyzzy"
	_, err := ParseWords(strings.Join(w, " "))
	var u *UnknownWordError
	if !errors.As(err, &u) || u.Index != 5 {
		t.Fatalf("%v", err)
	}
	if u.Error() != "5. kelime listede yok." {
		t.Fatal(u.Error())
	}
}

func TestChecksum(t *testing.T) {
	w := strings.Fields(vectors[0].words)
	found := false
	for _, cand := range words {
		if cand == w[11] {
			continue
		}
		w2 := append([]string(nil), w...)
		w2[11] = cand
		if _, err := ParseWords(strings.Join(w2, " ")); err == ErrChecksum {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("ErrChecksum üreten değişiklik yok")
	}
	// ilk kelimeyi değiştirmek de sağlamayı bozar (en az biri)
	bad := 0
	for _, cand := range words[:64] {
		w2 := append([]string(nil), w...)
		w2[0] = cand
		if _, err := ParseWords(strings.Join(w2, " ")); err == ErrChecksum {
			bad++
		}
	}
	if bad == 0 {
		t.Fatal("hiç ErrChecksum yok")
	}
}

func TestDeriveKeyPair(t *testing.T) {
	a := ent(t, vectors[0].ent)
	b := ent(t, vectors[3].ent)
	k1, err := DeriveKeyPair(a)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := DeriveKeyPair(a)
	k3, _ := DeriveKeyPair(b)
	if !bytes.Equal(k1.Bytes(), k2.Bytes()) || PublicBytes(k1) != PublicBytes(k2) {
		t.Fatal("deterministik değil")
	}
	if bytes.Equal(k1.Bytes(), k3.Bytes()) || PublicBytes(k1) == PublicBytes(k3) {
		t.Fatal("aynı anahtar")
	}
	if !bytes.Equal(k1.PublicKey().Bytes(), func() []byte { p := PublicBytes(k1); return p[:] }()) {
		t.Fatal("açık anahtar")
	}
}

func TestFingerprint(t *testing.T) {
	var pub [32]byte
	rand.Read(pub[:])
	fp := Fingerprint(pub)
	if !regexp.MustCompile(`^[0-9A-F]{4}(-[0-9A-F]{4}){3}$`).MatchString(fp) {
		t.Fatal(fp)
	}
	sum := sha256.Sum256(pub[:])
	if strings.ReplaceAll(fp, "-", "") != strings.ToUpper(hex.EncodeToString(sum[:8])) {
		t.Fatal("değer")
	}
}

func TestPubFile(t *testing.T) {
	var pub [32]byte
	rand.Read(pub[:])
	data := FormatPubFile(pub)
	if !bytes.HasPrefix(data, []byte("agj-kurtarma-1 ")) || len(data) != 15+64+1 || data[len(data)-1] != '\n' {
		t.Fatal(string(data))
	}
	got, err := ParsePubFile(data)
	if err != nil || got != pub {
		t.Fatal(err)
	}
	crlf := append(bytes.TrimSuffix(data, []byte("\n")), '\r', '\n')
	if got, err := ParsePubFile(crlf); err != nil || got != pub {
		t.Fatal("crlf", err)
	}
	h := hex.EncodeToString(pub[:])
	bad := []string{
		"", "\n", "agj-kurtarma-1 " + h, // sondaki satır sonu yok
		"agj-kurtarma-1 " + h + "\n\n",
		"agj-kurtarma-1  " + h + "\n",
		"agj-kurtarma-1 " + h[:62] + "\n",
		"agj-kurtarma-1 " + h + "00\n",
		"agj-kurtarma-1 " + strings.ToUpper(h) + "\n",
		"agj-kurtarma-1 " + strings.Repeat("g", 64) + "\n",
		"agj-kurtarma-2 " + h + "\n",
		" agj-kurtarma-1 " + h + "\n",
		"agj-kurtarma-1 " + h + " \n",
		"agj-kurtarma-1 " + h + "\r\r\n",
	}
	for _, s := range bad {
		if _, err := ParsePubFile([]byte(s)); err == nil {
			t.Errorf("kabul edildi: %q", s)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	if p, err := LoadPub(dir); p != nil || err != ErrNoPubFile {
		t.Fatal(p, err)
	}
	var a, b [32]byte
	rand.Read(a[:])
	rand.Read(b[:])
	for _, pub := range [][32]byte{a, b} { // ikincisi üzerine yazar
		if err := SavePub(dir, pub); err != nil {
			t.Fatal(err)
		}
		got, err := LoadPub(dir)
		if err != nil || got == nil || *got != pub {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != config.RecoveryPubFile {
		t.Fatalf("artık dosya: %v", ents)
	}
	os.WriteFile(filepath.Join(dir, config.RecoveryPubFile), []byte("çöp"), 0o600)
	if p, err := LoadPub(dir); p != nil || err == nil || err == ErrNoPubFile {
		t.Fatal("bozuk dosya", err)
	}
	// hata mesajı yol içermemeli
	err := SavePub(filepath.Join(dir, "yok", "klasor"), a)
	if err == nil || strings.Contains(err.Error(), "yok") && strings.Contains(err.Error(), dir) {
		t.Fatal(err)
	}
	if strings.Contains(err.Error(), dir) {
		t.Fatal("yol sızdı")
	}
}

func TestRandomIndexes(t *testing.T) {
	for i := 0; i < 200; i++ {
		x, err := RandomIndexes(12, 3)
		if err != nil || len(x) != 3 {
			t.Fatal(err, x)
		}
		for j, v := range x {
			if v < 0 || v >= 12 || (j > 0 && x[j-1] >= v) {
				t.Fatal(x)
			}
		}
	}
	if x, err := RandomIndexes(5, 5); err != nil || len(x) != 5 {
		t.Fatal(x, err)
	}
	if _, err := RandomIndexes(3, 4); err == nil {
		t.Fatal("k>n")
	}
}

func TestTurkishI(t *testing.T) {
	// Türkçe klavyede büyük harf: "illegal" -> "İLLEGAL" (ToLower tek başına bunu bozar).
	if _, ok := wordIdx["illegal"]; !ok {
		t.Fatal("illegal listede yok")
	}
	_, err := ParseWords("İLLEGAL abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	var u *UnknownWordError
	if errors.As(err, &u) {
		t.Fatalf("İLLEGAL tanınmalı: %v", err)
	}
	// Tam gidiş-dönüş: tüm 'i'ler İ / ı / I ile yazılır.
	e := ent(t, vectors[1].ent)
	for {
		w := strings.Join(EntropyToWords(e), " ")
		if strings.Contains(w, "i") {
			for _, rep := range []string{"İ", "ı", "I"} {
				in := strings.ReplaceAll(w, "i", rep)
				if rep != "ı" {
					in = strings.ToUpper(in)
				}
				if got, err := ParseWords(in); err != nil || got != e {
					t.Fatalf("%q: %v", in, err)
				}
			}
			return
		}
		e, _ = NewEntropy()
	}
}
