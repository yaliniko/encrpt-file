package console

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func fakePW(items ...string) PasswordReader {
	i := 0
	return func() ([]byte, error) {
		if i >= len(items) {
			return nil, io.EOF
		}
		s := items[i]
		i++
		return []byte(s), nil
	}
}

func newC(in string, pw PasswordReader) (*Console, *bytes.Buffer) {
	var out bytes.Buffer
	return NewWith(strings.NewReader(in), &out, pw), &out
}

func TestReadLineCRLFandLF(t *testing.T) {
	c, out := newC("bir\r\niki\nüç", nil)
	for _, want := range []string{"bir", "iki", "üç"} {
		got, err := c.ReadLine("> ")
		if err != nil || got != want {
			t.Fatalf("got %q,%v want %q", got, err, want)
		}
	}
	if _, err := c.ReadLine(""); err != io.EOF {
		t.Fatalf("EOF bekleniyordu: %v", err)
	}
	if !strings.Contains(out.String(), "> ") {
		t.Fatal("prompt yazılmadı")
	}
}

func TestReadNewPasswordMismatchLoop(t *testing.T) {
	c, out := newC("", fakePW("abc", "abd", "xyz", "xyz"))
	pw, err := c.ReadNewPassword()
	if err != nil || string(pw) != "xyz" {
		t.Fatalf("got %q,%v", pw, err)
	}
	if !strings.Contains(out.String(), "Parolalar eşleşmedi.") {
		t.Fatal("eşleşmeme mesajı yok")
	}
}

func TestReadPasswordEmptyRetries(t *testing.T) {
	c, out := newC("", fakePW("", "sifre"))
	pw, err := c.ReadPassword("P: ")
	if err != nil || string(pw) != "sifre" {
		t.Fatalf("got %q,%v", pw, err)
	}
	if !strings.Contains(out.String(), "Parola boş olamaz.") {
		t.Fatal("boş parola mesajı yok")
	}
}

func TestReadPasswordNFC(t *testing.T) {
	c, _ := newC("", fakePW("e\u0301"))
	pw, err := c.ReadPassword("P: ")
	if err != nil || string(pw) != "\u00e9" {
		t.Fatalf("got %+q,%v", pw, err)
	}
}

func TestReadPasswordError(t *testing.T) {
	c, _ := newC("", fakePW())
	if _, err := c.ReadPassword("P: "); !errors.Is(err, io.EOF) {
		t.Fatalf("got %v", err)
	}
}

func TestChoose(t *testing.T) {
	c, out := newC("x\n\nsc\nS\n", nil)
	r, err := c.Choose("? ", "sc")
	if err != nil || r != 's' {
		t.Fatalf("got %q,%v", r, err)
	}
	if strings.Count(out.String(), "Geçersiz seçim.") != 3 {
		t.Fatalf("3 geçersiz bekleniyordu: %q", out.String())
	}
}

func TestChooseTurkishLetters(t *testing.T) {
	// "İ" ve "ı" ASCII i/I ile eşleşmemeli.
	c, _ := newC("İ\nı\nI\n", nil)
	r, err := c.Choose("? ", "i")
	if err != nil || r != 'i' {
		t.Fatalf("got %q,%v", r, err)
	}
	// İlk iki giriş geçersiz sayılmış olmalı: üçüncü satırı tükettik.
	if _, err := c.ReadLine(""); err != io.EOF {
		t.Fatalf("giriş tükenmiş olmalı: %v", err)
	}
}

func TestConfirmWord(t *testing.T) {
	c, _ := newC("evet\nhayır\n", nil)
	if ok, _ := c.ConfirmWord("? ", "evet"); !ok {
		t.Fatal("evet true olmalı")
	}
	if ok, _ := c.ConfirmWord("? ", "evet"); ok {
		t.Fatal("hayır false olmalı")
	}
}

func TestLineAsyncThenReadLine(t *testing.T) {
	pr, pw := io.Pipe()
	var out bytes.Buffer
	c := NewWith(pr, &out, nil)
	ch := c.LineAsync()
	if ch2 := c.LineAsync(); ch2 != ch {
		t.Fatal("bekleyen okumanın kanalı dönmeli")
	}
	select {
	case <-ch:
		t.Fatal("henüz sonuç olmamalı")
	case <-time.After(50 * time.Millisecond):
	}
	got := make(chan string, 1)
	go func() {
		s, _ := c.ReadLine("")
		got <- s
	}()
	time.Sleep(20 * time.Millisecond)
	_, _ = pw.Write([]byte("merhaba\r\nikinci\n"))
	select {
	case s := <-got:
		if s != "merhaba" {
			t.Fatalf("got %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("zaman aşımı")
	}
	// Sonuç tüketildi; sıradaki okuma ikinci satırı vermeli.
	s, err := c.ReadLine("")
	if err != nil || s != "ikinci" {
		t.Fatalf("got %q,%v", s, err)
	}
}

func TestLineAsyncResultViaChannel(t *testing.T) {
	c, _ := newC("a\nb\n", nil)
	r := <-c.LineAsync()
	if r.Err != nil || r.Line != "a" {
		t.Fatalf("got %+v", r)
	}
	r = <-c.LineAsync()
	if r.Line != "b" {
		t.Fatalf("got %+v", r)
	}
}

func TestReadPasswordWhilePending(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	c := NewWith(pr, io.Discard, fakePW("x"))
	_ = c.LineAsync()
	if _, err := c.ReadPassword("P: "); !errors.Is(err, ErrPending) {
		t.Fatalf("hata bekleniyordu: %v", err)
	}
}

func TestReadPasswordAfterConsumedAsync(t *testing.T) {
	c, _ := newC("a\n", fakePW("pw"))
	<-c.LineAsync()
	pw, err := c.ReadPassword("P: ")
	if err != nil || string(pw) != "pw" {
		t.Fatalf("got %q,%v", pw, err)
	}
}

func TestCleanPath(t *testing.T) {
	cases := map[string]string{
		`  "C:\a b\c.txt"  `: `C:\a b\c.txt`,
		`C:\x\y.txt`:         `C:\x\y.txt`,
		` "D:\z" `:           `D:\z`,
		`""`:                 ``,
		"  ":                 ``,
		`"C:\a b"`:           `C:\a b`,
	}
	for in, want := range cases {
		if got := CleanPath(in); got != want {
			t.Errorf("CleanPath(%q)=%q want %q", in, got, want)
		}
	}
}
