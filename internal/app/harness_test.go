package app

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agj/internal/config"
	"agj/internal/console"
	"agj/internal/format"
	"agj/internal/pack"
)

var testArgon = config.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, KeyLen: 32}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// step: çıktıda wait (nth kez) görününce bir satır girdi verir.
type step struct {
	wait string
	nth  int
	send func(out string) string
}

func S(wait, send string) step {
	return step{wait: wait, nth: 1, send: func(string) string { return send }}
}
func SN(wait string, nth int, send string) step {
	return step{wait: wait, nth: nth, send: func(string) string { return send }}
}
func SF(wait string, nth int, f func(out string) string) step {
	return step{wait: wait, nth: nth, send: f}
}

// scriptReader adımları sırayla, ilgili çıktı görününce üretir; bitince EOF.
type scriptReader struct {
	mu    sync.Mutex
	out   *syncBuf
	steps []step
	i     int
	t     *testing.T
}

func (r *scriptReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.i >= len(r.steps) {
		return 0, io.EOF
	}
	st := r.steps[r.i]
	r.i++
	deadline := time.Now().Add(10 * time.Second)
	for strings.Count(r.out.String(), st.wait) < st.nth {
		if time.Now().After(deadline) {
			r.t.Errorf("adım zaman aşımı: %q bekleniyordu; çıktı:\n%s", st.wait, r.out.String())
			return 0, io.EOF
		}
		time.Sleep(2 * time.Millisecond)
	}
	return copy(p, st.send(r.out.String())+"\n"), nil
}

type env struct {
	t                         *testing.T
	base, work, tmp, exe      string
	timeout, warn, ext, retry time.Duration
}

func newEnv(t *testing.T) *env {
	t.Helper()
	base := t.TempDir()
	e := &env{t: t, base: base, work: filepath.Join(base, "work"), tmp: filepath.Join(base, "tmp"), exe: filepath.Join(base, "exe"),
		timeout: 30 * time.Second, warn: time.Second, ext: time.Minute, retry: 20 * time.Millisecond}
	for _, d := range []string{e.work, e.tmp, e.exe} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", e.tmp)
	return e
}

type runOpts struct {
	steps      []step
	in         io.Reader // steps yerine
	pws        []string
	afterReady func(string)
	signals    <-chan os.Signal
}

func (e *env) newApp(o runOpts, out *syncBuf) *App {
	var in io.Reader = o.in
	if in == nil {
		in = &scriptReader{out: out, steps: o.steps, t: e.t}
	}
	var mu sync.Mutex
	pws := append([]string(nil), o.pws...)
	pr := func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(pws) == 0 {
			return nil, errors.New("test: parola kalmadı")
		}
		p := pws[0]
		pws = pws[1:]
		return []byte(p), nil
	}
	return &App{
		Con: console.NewWith(in, out, pr), ExeDir: e.exe, Argon: []config.Argon2Params{testArgon},
		Timeout: e.timeout, WarnBefore: e.warn, Extend: e.ext, RetryEvery: e.retry,
		afterReady: o.afterReady, signals: o.signals,
	}
}

func (e *env) run(o runOpts, args ...string) (int, string) {
	e.t.Helper()
	out := &syncBuf{}
	a := e.newApp(o, out)
	done := make(chan int, 1)
	go func() { done <- a.Main(args) }()
	select {
	case c := <-done:
		return c, out.String()
	case <-time.After(30 * time.Second):
		e.t.Fatalf("Main zaman aşımı; çıktı:\n%s", out.String())
	}
	return -1, ""
}

// noLeak çıktıda yol/ad sızıntısı olmadığını doğrular ("Hazır. Klasör:" satırı hariç).
func (e *env) noLeak(out string, names ...string) {
	e.t.Helper()
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "Hazır. Klasör:") {
			keep = append(keep, l)
		}
	}
	s := strings.Join(keep, "\n")
	for _, bad := range append([]string{e.base, e.work, e.tmp, e.exe}, names...) {
		if bad != "" && strings.Contains(s, bad) {
			e.t.Errorf("çıktıda %q sızdı:\n%s", bad, s)
		}
	}
}

func (e *env) write(rel, content string) string {
	e.t.Helper()
	p := filepath.Join(e.work, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

var agjName = regexp.MustCompile(`^[0-9a-f]{8}\.agj$`)

// agjIn dir içindeki tek .agj dosyasını döner.
func (e *env) agjIn(dir string) string {
	e.t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	var found []string
	for _, d := range ents {
		if filepath.Ext(d.Name()) == ".tmp" {
			e.t.Errorf("yan dosya kaldı: %s", d.Name())
		}
		if agjName.MatchString(d.Name()) {
			found = append(found, filepath.Join(dir, d.Name()))
		}
	}
	if len(found) != 1 {
		e.t.Fatalf("1 .agj bekleniyordu, %d bulundu", len(found))
	}
	return found[0]
}

func (e *env) tmpEmpty() {
	e.t.Helper()
	ents, err := os.ReadDir(e.tmp)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(ents) != 0 {
		e.t.Errorf("geçici klasörde artık var: %d öğe", len(ents))
	}
}

// open .agj'yi (küçük Argon ayarıyla) açıp payload'ı yeni bir klasöre çıkarır; öğe yolunu döner.
func (e *env) open(agj, pw string) (string, error) {
	e.t.Helper()
	copies, err := readHeaders(agj)
	if err != nil {
		return "", err
	}
	u, err := format.UnlockWithPassword(copies, []byte(pw), []config.Argon2Params{testArgon})
	if err != nil {
		return "", err
	}
	dest, err := os.MkdirTemp(e.base, "chk")
	if err != nil {
		e.t.Fatal(err)
	}
	br, c, err := openBody(agj, u.FileKey)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return pack.ReadPayload(br, dest)
}

func (e *env) content(agj, pw string) string {
	e.t.Helper()
	item, err := e.open(agj, pw)
	if err != nil {
		e.t.Fatalf("açılamadı: %v", err)
	}
	b, err := os.ReadFile(item)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) encryptFile(path, pw string) string {
	e.t.Helper()
	code, out := e.run(runOpts{steps: []step{S("Çöz (c)", "s")}, pws: []string{pw, pw}}, path)
	if code != 0 {
		e.t.Fatalf("şifreleme başarısız: %s", out)
	}
	return e.agjIn(filepath.Dir(path))
}

var wordLine = regexp.MustCompile(`(?m)^(\d+)\. ([a-z]+)$`)
var askLine = regexp.MustCompile(`(\d+)\. kelime: `)

// makeKey menüden anahtar üretir; 12 kelimeyi döner. overwrite ise "evet" der.
func (e *env) makeKey(overwrite bool) []string {
	e.t.Helper()
	var words []string
	answer := func(out string) string {
		if words == nil {
			words = make([]string, 12)
			for _, m := range wordLine.FindAllStringSubmatch(out, -1) {
				n, _ := strconv.Atoi(m[1])
				words[n-1] = m[2]
			}
		}
		ms := askLine.FindAllStringSubmatch(out, -1)
		n, _ := strconv.Atoi(ms[len(ms)-1][1])
		return strings.ToUpper(" " + words[n-1] + " ")
	}
	steps := []step{S("Seçiminiz", "1")}
	if overwrite {
		steps = append(steps, S("Üzerine yazmak", "evet"))
	}
	steps = append(steps, SF("kelime: ", 1, answer), SF("kelime: ", 2, answer), SF("kelime: ", 3, answer), SN("Seçiminiz", 2, "0"))
	code, out := e.run(runOpts{steps: steps})
	if code != 0 || !strings.Contains(out, "Parmak izi:") {
		e.t.Fatalf("anahtar üretilemedi: %s", out)
	}
	e.noLeak(out)
	return words
}
