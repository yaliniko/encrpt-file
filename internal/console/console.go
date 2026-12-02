package console

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/text/unicode/norm"
)

// PasswordReader eko kapalı tek satır okur (satır sonu hariç, ham UTF-8).
type PasswordReader func() ([]byte, error)

// LineResult LineAsync'in sonucudur.
type LineResult struct {
	Line string
	Err  error
}

// pendingRead bekleyen (başlatılmış) bir satır okumasıdır.
type pendingRead struct {
	ch       chan LineResult // tek elemanlı tamponlu kanal
	finished bool            // sonuç kanala konuldu (mu altında)
}

// Console stdin/stdout üzerinde tek okuma noktasıdır.
type Console struct {
	in  *bufio.Reader
	out io.Writer
	pw  PasswordReader

	// discardBuffered gerçek konsolda parola okumadan önce bufio tamponunda
	// kalan veriyi atar (bkz. ReadPassword).
	discardBuffered bool

	mu      sync.Mutex
	pending *pendingRead
}

// New gerçek stdin/stdout ve platform parola okuyucusuyla Console oluşturur.
func New() *Console {
	c := NewWith(os.Stdin, os.Stdout, platformPasswordReader)
	c.discardBuffered = true
	return c
}

// NewWith testler için girişi, çıkışı ve parola okuyucusunu verir.
func NewWith(in io.Reader, out io.Writer, pw PasswordReader) *Console {
	return &Console{in: bufio.NewReader(in), out: out, pw: pw}
}

// Printf biçimlenmiş metin yazar.
func (c *Console) Printf(format string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = io.WriteString(c.out, fmt.Sprintf(format, a...))
}

// Println satır sonlu yazar.
func (c *Console) Println(a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = io.WriteString(c.out, fmt.Sprintln(a...))
}

func (c *Console) write(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = io.WriteString(c.out, s)
}

// readLineRaw tamponlu girdiden bir satır okur; satır sonu kırpılır.
func (c *Console) readLineRaw() LineResult {
	s, err := c.in.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return LineResult{Err: err}
	}
	return LineResult{Line: strings.TrimRight(s, "\r\n")}
}

// activeLocked bekleyen ve henüz tüketilmemiş okuma varsa onu döner (mu altında).
func (c *Console) activeLocked() *pendingRead {
	p := c.pending
	if p == nil {
		return nil
	}
	if p.finished && len(p.ch) == 0 {
		c.pending = nil // sonuç tüketilmiş
		return nil
	}
	return p
}

func (c *Console) startLocked() *pendingRead {
	p := &pendingRead{ch: make(chan LineResult, 1)}
	c.pending = p
	go func() {
		res := c.readLineRaw()
		c.mu.Lock()
		p.ch <- res
		p.finished = true
		c.mu.Unlock()
	}()
	return p
}

// LineAsync bir satır okuması başlatır (bekleyen varsa onun kanalını döner).
func (c *Console) LineAsync() <-chan LineResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.activeLocked(); p != nil {
		return p.ch
	}
	return c.startLocked().ch
}

// ReadLine prompt'u yazıp bir satır okur. Bekleyen LineAsync okuması varsa
// onun sonucunu kullanır.
func (c *Console) ReadLine(prompt string) (string, error) {
	if prompt != "" {
		c.write(prompt)
	}
	c.mu.Lock()
	p := c.activeLocked()
	if p == nil {
		p = c.startLocked()
	}
	c.mu.Unlock()
	res := <-p.ch
	return res.Line, res.Err
}

// ErrPending bekleyen satır okuması varken parola istenirse döner.
var ErrPending = errors.New("bekleyen bir satır okuması varken parola okunamaz")

// ReadPassword eko kapalı parola okur, NFC'ye çevirir; boşsa yeniden sorar.
//
// Gerçek konsolda parola okuyucu ham tutamacı kullanır; bufio tamponunda
// (örn. yapıştırılan çok satırlı metinden) kalan veri varsa parola yerine
// kullanılmaz, atılır ve ekolu satır olarak okunmuş sayılır.
func (c *Console) ReadPassword(prompt string) ([]byte, error) {
	for {
		c.mu.Lock()
		busy := c.activeLocked() != nil
		c.mu.Unlock()
		if busy {
			return nil, ErrPending
		}
		if c.discardBuffered {
			if n := c.in.Buffered(); n > 0 {
				_, _ = c.in.Discard(n)
			}
		}
		c.write(prompt)
		raw, err := c.pw()
		if err != nil {
			zero(raw)
			return nil, err
		}
		pw := norm.NFC.Bytes(raw)
		if len(raw) > 0 && len(pw) > 0 && &pw[0] != &raw[0] {
			zero(raw)
		}
		if len(pw) == 0 {
			c.Println("Parola boş olamaz.")
			continue
		}
		return pw, nil
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ReadNewPassword parolayı iki kez sorar; eşleşmezse baştan başlar.
func (c *Console) ReadNewPassword() ([]byte, error) {
	for {
		a, err := c.ReadPassword("Yeni parola: ")
		if err != nil {
			return nil, err
		}
		b, err := c.ReadPassword("Parolayı tekrar yazın: ")
		if err != nil {
			zero(a)
			return nil, err
		}
		same := string(a) == string(b)
		zero(b)
		if same {
			return a, nil
		}
		zero(a)
		c.Println("Parolalar eşleşmedi.")
	}
}

func asciiLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// Choose options içindeki harflerden birini seçtirir (yalnızca ASCII harf
// duyarsız); geçersizse tekrar sorar. Seçilen harf options'taki biçimiyle döner.
func (c *Console) Choose(prompt string, options string) (rune, error) {
	for {
		line, err := c.ReadLine(prompt)
		if err != nil {
			return 0, err
		}
		rs := []rune(strings.TrimSpace(line))
		if len(rs) == 1 {
			want := asciiLower(rs[0])
			for _, o := range options {
				if asciiLower(o) == want && want < 0x80 {
					return o, nil
				}
			}
		}
		c.Println("Geçersiz seçim.")
	}
}

// ConfirmWord kullanıcı tam olarak word yazarsa true döner.
func (c *Console) ConfirmWord(prompt, word string) (bool, error) {
	line, err := c.ReadLine(prompt)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(line) == word, nil
}

// CleanPath baş/son boşlukları ve sarmalayan çift tırnakları temizler.
func CleanPath(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"`)
	return strings.TrimSpace(s)
}
