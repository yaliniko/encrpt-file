package format

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"agj/internal/config"
)

var testParams = config.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, KeyLen: 32}

func randBytes(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func mustKey(t testing.TB) [KeySize]byte {
	k, err := NewFileKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func encryptBody(t testing.TB, key [KeySize]byte, data []byte) []byte {
	var out bytes.Buffer
	w, err := NewBodyWriter(&out, key)
	if err != nil {
		t.Fatal(err)
	}
	// Karışık boyutlarla yaz.
	rest := data
	for step := 1; len(rest) > 0; step = step*3 + 1 {
		n := min(step, len(rest))
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func readAllBuf(r io.Reader, bufSize int) ([]byte, error) {
	var out []byte
	buf := make([]byte, bufSize)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

func decryptBody(key [KeySize]byte, ct []byte) ([]byte, error) {
	r, err := NewBodyReader(bytes.NewReader(ct), key)
	if err != nil {
		return nil, err
	}
	return readAllBuf(r, 5000)
}

func TestBodyRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 65535, 65536, 65537, 3 * 65536, 1<<20 + 12345}
	for _, size := range sizes {
		key := mustKey(t)
		data := randBytes(t, size)
		ct := encryptBody(t, key, data)
		chunks := (size + chunkSize - 1) / chunkSize
		if chunks == 0 {
			chunks = 1
		}
		if want := size + chunks*tagSize; len(ct) != want {
			t.Fatalf("size %d: ct len %d want %d", size, len(ct), want)
		}
		for _, bs := range []int{1, 7, 4096, 100000} {
			if bs == 1 && size > 70000 {
				continue
			}
			r, _ := NewBodyReader(iotest.OneByteReader(bytes.NewReader(ct)), key)
			got, err := readAllBuf(r, bs)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("size %d buf %d: err=%v eq=%v", size, bs, err, bytes.Equal(got, data))
			}
			// EOF sonrası tekrar okuma EOF kalmalı.
			if n, err := r.Read(make([]byte, 4)); n != 0 || err != io.EOF {
				t.Fatalf("after EOF: %d %v", n, err)
			}
		}
	}
}

func TestBodyTamper(t *testing.T) {
	key := mustKey(t)
	data := randBytes(t, 2*65536+100)
	ct := encryptBody(t, key, data)

	expectFail := func(name string, c []byte, k [KeySize]byte) {
		t.Helper()
		r, err := NewBodyReader(bytes.NewReader(c), k)
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		buf := make([]byte, 1000)
		for {
			n, err := r.Read(buf)
			got = append(got, buf[:n]...)
			if err == io.EOF {
				t.Fatalf("%s: hata beklenirdi", name)
			}
			if err != nil {
				if !errors.Is(err, ErrOpen) {
					t.Fatalf("%s: %v", name, err)
				}
				// Kalıcı hata.
				if _, err2 := r.Read(buf); err2 != err {
					t.Fatalf("%s: sticky değil: %v", name, err2)
				}
				break
			}
		}
		if !bytes.HasPrefix(data, got) {
			t.Fatalf("%s: yanlış içerik verildi", name)
		}
	}

	sealed := sealedSize
	// kırpma
	expectFail("son bayt", ct[:len(ct)-1], key)
	expectFail("son parça", ct[:2*sealed], key)
	expectFail("ilk parça", ct[:sealed], key)
	expectFail("boş", nil, key)
	expectFail("kısa", ct[:10], key)
	expectFail("sınırda kesme", ct[:sealed], key)
	// ek bayt
	expectFail("ek bayt", append(append([]byte{}, ct...), 0), key)
	expectFail("ek parça", append(append([]byte{}, ct...), ct[:sealed]...), key)
	// yer değiştirme
	sw := append([]byte{}, ct...)
	copy(sw[:sealed], ct[sealed:2*sealed])
	copy(sw[sealed:2*sealed], ct[:sealed])
	expectFail("yer değiştirme", sw, key)
	// yanlış anahtar
	expectFail("yanlış anahtar", ct, mustKey(t))
	// her bölgede bir bayt
	for _, pos := range []int{0, 1, 100, sealed - 1, sealed, sealed + 5, 2*sealed - 1, 2 * sealed, 2*sealed + 50, len(ct) - 1} {
		c := append([]byte{}, ct...)
		c[pos] ^= 0x01
		expectFail("bayt değişimi", c, key)
	}
}

func TestBodyExactMultipleTruncation(t *testing.T) {
	key := mustKey(t)
	ct := encryptBody(t, key, randBytes(t, 2*65536))
	if len(ct) != 2*sealedSize {
		t.Fatalf("len %d", len(ct))
	}
	if _, err := decryptBody(key, ct[:sealedSize]); !errors.Is(err, ErrOpen) {
		t.Fatalf("err %v", err)
	}
	// Boş son parça yalnızca 0. parçada kabul: tam parçadan sonra boş etiket parçası reddedilir.
	empty := encryptBody(t, key, nil)
	if len(empty) != tagSize {
		t.Fatalf("empty len %d", len(empty))
	}
	if _, err := decryptBody(key, append(append([]byte{}, ct[:sealedSize]...), empty...)); !errors.Is(err, ErrOpen) {
		t.Fatalf("err %v", err)
	}
}

func TestBodyWriterMisuse(t *testing.T) {
	var out bytes.Buffer
	w, _ := NewBodyWriter(&out, mustKey(t))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err == nil {
		t.Fatal("ikinci Close hata vermeli")
	}
	if _, err := w.Write([]byte{1}); err == nil {
		t.Fatal("Close sonrası Write hata vermeli")
	}
}

func TestHeaderBasics(t *testing.T) {
	var h Header
	copy(h.Salt[:], randBytes(t, 16))
	copy(h.PasswordBox[:], randBytes(t, PasswordBoxSize))
	copy(h.RecoveryBox[:], randBytes(t, RecoveryBoxSize))
	if len(h.Marshal()) != HeaderCopySize {
		t.Fatal("marshal boyutu")
	}
	var buf bytes.Buffer
	if err := WriteHeader(&buf, h); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != HeaderSize || !bytes.Equal(buf.Bytes()[:192], buf.Bytes()[192:]) {
		t.Fatal("WriteHeader")
	}
	got, err := ReadHeaders(bytes.NewReader(buf.Bytes()))
	if err != nil || got[0] != h || got[1] != h {
		t.Fatalf("ReadHeaders %v", err)
	}
	if _, err := ReadHeaders(bytes.NewReader(buf.Bytes()[:383])); !errors.Is(err, ErrOpen) {
		t.Fatalf("kısa: %v", err)
	}
	if _, err := ReadHeaders(bytes.NewReader(nil)); !errors.Is(err, ErrOpen) {
		t.Fatalf("boş: %v", err)
	}
}

func makeHeader(t testing.TB, pw []byte, key [KeySize]byte, pub *[32]byte) Header {
	salt, err := NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	kek := DeriveKEK(pw, salt, testParams)
	pb, err := SealPasswordBox(kek, key)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := SealRecoveryBox(pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return Header{Salt: salt, PasswordBox: pb, RecoveryBox: rb}
}

func TestUnlockPassword(t *testing.T) {
	key := mustKey(t)
	pw := []byte("doğru parola")
	h := makeHeader(t, pw, key, nil)
	known := []config.Argon2Params{testParams}

	u, err := UnlockWithPassword([2]Header{h, h}, pw, known)
	if err != nil || u.FileKey != key || u.Header != h || u.Params != testParams || len(u.KEK) != 32 {
		t.Fatalf("açma: %v", err)
	}
	if _, err := UnlockWithPassword([2]Header{h, h}, []byte("yanlış"), known); !errors.Is(err, ErrOpen) {
		t.Fatalf("yanlış parola: %v", err)
	}

	// Birinci kopya bozuk.
	bad := h
	bad.PasswordBox[30] ^= 1
	u, err = UnlockWithPassword([2]Header{bad, h}, pw, known)
	if err != nil || u.FileKey != key || u.Header != h {
		t.Fatalf("ikinci kopya: %v", err)
	}
	// Bozuk kopyanın tuzu farklıysa da çalışır.
	bad2 := h
	bad2.Salt[0] ^= 1
	if u, err = UnlockWithPassword([2]Header{bad2, h}, pw, known); err != nil || u.FileKey != key {
		t.Fatalf("tuz bozuk: %v", err)
	}
	// İkisi de bozuk.
	bad3 := h
	bad3.PasswordBox[0] ^= 1
	if _, err := UnlockWithPassword([2]Header{bad, bad3}, pw, known); !errors.Is(err, ErrOpen) {
		t.Fatalf("ikisi bozuk: %v", err)
	}
	// Bilinmeyen ayar.
	other := testParams
	other.Time = 2
	if _, err := UnlockWithPassword([2]Header{h, h}, pw, []config.Argon2Params{other}); !errors.Is(err, ErrOpen) {
		t.Fatalf("ayar: %v", err)
	}
	// Çoklu ayar: ikincisi ile açılır.
	if u, err = UnlockWithPassword([2]Header{h, h}, pw, []config.Argon2Params{other, testParams}); err != nil || u.Params != testParams {
		t.Fatalf("çoklu ayar: %v", err)
	}
}

func TestDeriveCount(t *testing.T) {
	orig := argonIDKey
	defer func() { argonIDKey = orig }()
	key := mustKey(t)
	pw := []byte("p")
	h := makeHeader(t, pw, key, nil)

	count := 0
	argonIDKey = func(p, s []byte, tm, m uint32, th uint8, kl uint32) []byte {
		count++
		return orig(p, s, tm, m, th, kl)
	}
	// Aynı tuz, iki kopya, yanlış parola: tek türetme.
	bad := h
	bad.PasswordBox[5] ^= 1
	_, _ = UnlockWithPassword([2]Header{bad, h}, []byte("x"), []config.Argon2Params{testParams})
	if count != 1 {
		t.Fatalf("sayaç %d, 1 beklenirdi", count)
	}
	// Farklı tuz: iki türetme.
	count = 0
	d := h
	d.Salt[1] ^= 1
	_, _ = UnlockWithPassword([2]Header{d, h}, []byte("x"), []config.Argon2Params{testParams})
	if count != 2 {
		t.Fatalf("sayaç %d, 2 beklenirdi", count)
	}
	// Özdeş kopyalar: tek.
	count = 0
	_, _ = UnlockWithPassword([2]Header{h, h}, []byte("x"), []config.Argon2Params{testParams})
	if count != 1 {
		t.Fatalf("sayaç %d", count)
	}
}

func TestRecoveryBox(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())
	key := mustKey(t)

	sawHigh, sawLow := false, false
	for i := 0; i < 64; i++ {
		box, err := SealRecoveryBox(&pub, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := OpenRecoveryBox(priv, box)
		if err != nil || got != key {
			t.Fatalf("açma: %v", err)
		}
		if box[31]&0x80 != 0 {
			sawHigh = true
		} else {
			sawLow = true
		}
	}
	if !sawHigh || !sawLow {
		t.Fatal("üst bit rastgele değil")
	}

	// Üst bit çevrilse de açılır.
	box, _ := SealRecoveryBox(&pub, key)
	box[31] ^= 0x80
	if got, err := OpenRecoveryBox(priv, box); err != nil || got != key {
		t.Fatalf("üst bit çevrilince: %v", err)
	}
	// Bir bayt bozulursa açılmaz.
	box[50] ^= 1
	if _, err := OpenRecoveryBox(priv, box); !errors.Is(err, ErrOpen) {
		t.Fatalf("bozuk: %v", err)
	}
	// Yanlış özel anahtar.
	box, _ = SealRecoveryBox(&pub, key)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := OpenRecoveryBox(other, box); !errors.Is(err, ErrOpen) {
		t.Fatalf("yanlış anahtar: %v", err)
	}
	if _, err := OpenRecoveryBox(nil, box); !errors.Is(err, ErrOpen) {
		t.Fatalf("nil: %v", err)
	}
	// nil alıcı.
	nb, err := SealRecoveryBox(nil, key)
	if err != nil || len(nb) != RecoveryBoxSize {
		t.Fatal("nil alıcı")
	}
	if _, err := OpenRecoveryBox(priv, nb); !errors.Is(err, ErrOpen) {
		t.Fatalf("nil kutu açıldı: %v", err)
	}
	// Düşük dereceli (sıfır) geçici açık anahtar: ErrOpen.
	var zero [RecoveryBoxSize]byte
	if _, err := OpenRecoveryBox(priv, zero); !errors.Is(err, ErrOpen) {
		t.Fatalf("sıfır: %v", err)
	}
	// Sıfır alıcı anahtar yazarken hata verir.
	var zp [32]byte
	if _, err := SealRecoveryBox(&zp, key); err == nil {
		t.Fatal("sıfır alıcı kabul edildi")
	}
}

func TestUnlockWithRecovery(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())
	key := mustKey(t)
	h := makeHeader(t, []byte("p"), key, &pub)
	bad := h
	bad.RecoveryBox[60] ^= 1
	fk, op, err := UnlockWithRecovery([2]Header{bad, h}, priv)
	if err != nil || fk != key || op != h {
		t.Fatalf("kurtarma: %v", err)
	}
	if _, _, err := UnlockWithRecovery([2]Header{bad, bad}, priv); !errors.Is(err, ErrOpen) {
		t.Fatalf("bozuk: %v", err)
	}
}

func TestHeadersLookRandom(t *testing.T) {
	key := mustKey(t)
	a := makeHeader(t, []byte("p"), key, nil).Marshal()
	b := makeHeader(t, []byte("p"), key, nil).Marshal()
	same := 0
	for i := range a {
		if a[i] == b[i] {
			same++
		}
	}
	// Rastgele için beklenen ~192/256; 20'den fazlası şüpheli.
	if same > 20 {
		t.Fatalf("başlıklar çok benzer: %d eşit bayt", same)
	}
	// Tam dosya: başlıklarda sabit önek yok.
	var o1, o2 bytes.Buffer
	h1 := makeHeader(t, []byte("p"), key, nil)
	h2 := makeHeader(t, []byte("p"), key, nil)
	_ = WriteHeader(&o1, h1)
	_ = WriteHeader(&o2, h2)
	if bytes.Equal(o1.Bytes()[:8], o2.Bytes()[:8]) {
		t.Fatal("sabit önek")
	}
}

func TestFullFileFlow(t *testing.T) {
	pw := []byte("parola")
	key := mustKey(t)
	h := makeHeader(t, pw, key, nil)
	data := randBytes(t, 150000)

	var file bytes.Buffer
	if err := WriteHeader(&file, h); err != nil {
		t.Fatal(err)
	}
	w, _ := NewBodyWriter(&file, key)
	w.Write(data)
	w.Close()

	r := bytes.NewReader(file.Bytes())
	hs, err := ReadHeaders(r)
	if err != nil {
		t.Fatal(err)
	}
	u, err := UnlockWithPassword(hs, pw, []config.Argon2Params{testParams})
	if err != nil {
		t.Fatal(err)
	}
	br, _ := NewBodyReader(r, u.FileKey)
	got, err := io.ReadAll(br)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("akış: %v", err)
	}
}
