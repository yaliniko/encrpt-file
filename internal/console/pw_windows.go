//go:build windows

package console

import (
	"io"
	"os"
	"os/signal"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// platformPasswordReader konsol girişinde ekoyu kapatıp ReadConsoleW ile
// satırı okur. Eski mod her durumda geri yüklenir; Ctrl+C gelirse (süreç
// ölmeden önce) mod geri yüklenir ve süreç 130 koduyla çıkar.
func platformPasswordReader() ([]byte, error) {
	h, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil {
		return nil, err
	}
	var orig uint32
	if err := windows.GetConsoleMode(h, &orig); err != nil {
		return nil, err // konsol değil (yönlendirilmiş giriş)
	}
	if err := windows.SetConsoleMode(h, orig&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	var once sync.Once
	restore := func() { once.Do(func() { _ = windows.SetConsoleMode(h, orig) }) }
	defer func() {
		restore()
		_, _ = os.Stdout.WriteString("\r\n")
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	done := make(chan struct{})
	defer func() {
		signal.Stop(sig)
		close(done)
	}()
	go func() {
		select {
		case <-sig:
			restore()
			_, _ = os.Stdout.WriteString("\r\n")
			os.Exit(130)
		case <-done:
		}
	}()

	var units []uint16
	defer func() {
		for i := range units {
			units[i] = 0
		}
	}()
	buf := make([]uint16, 256)
	defer func() {
		for i := range buf {
			buf[i] = 0
		}
	}()
	for {
		var n uint32
		if err := windows.ReadConsole(h, &buf[0], uint32(len(buf)), &n, nil); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, io.EOF
		}
		units = append(units, buf[:n]...)
		if units[len(units)-1] == '\n' {
			break
		}
	}
	for len(units) > 0 && (units[len(units)-1] == '\n' || units[len(units)-1] == '\r') {
		units = units[:len(units)-1]
	}
	out := make([]byte, 0, len(units)*3)
	for i := 0; i < len(units); {
		r := rune(units[i])
		if utf16.IsSurrogate(r) && i+1 < len(units) {
			if d := utf16.DecodeRune(r, rune(units[i+1])); d != utf8.RuneError {
				r = d
				i++
			}
		}
		i++
		out = utf8.AppendRune(out, r)
	}
	return out, nil
}
