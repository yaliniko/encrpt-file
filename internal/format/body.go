package format

import (
	"bufio"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"agj/internal/config"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	chunkSize  = config.ChunkSize
	tagSize    = chacha20poly1305.Overhead
	sealedSize = chunkSize + tagSize
)

func newBodyAEAD(fileKey [KeySize]byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, fileKey[:], nil, "agj v1 govde", 32)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k)
}

// nonce: 11 bayt büyük-endian sayaç (üst 3 bayt sıfır, sayaç uint64) ‖ son bayrağı.
func chunkNonce(n *[chacha20poly1305.NonceSize]byte, counter uint64, last bool) {
	*n = [chacha20poly1305.NonceSize]byte{}
	binary.BigEndian.PutUint64(n[3:11], counter)
	if last {
		n[11] = 1
	}
}

type bodyWriter struct {
	w       io.Writer
	aead    cipher.AEAD
	buf     []byte
	out     []byte
	counter uint64
	closed  bool
	err     error
}

// NewBodyWriter gövde akışı yazıcısı döner; Close son parçayı yazar.
func NewBodyWriter(w io.Writer, fileKey [KeySize]byte) (io.WriteCloser, error) {
	aead, err := newBodyAEAD(fileKey)
	if err != nil {
		return nil, err
	}
	return &bodyWriter{w: w, aead: aead, buf: make([]byte, 0, chunkSize), out: make([]byte, 0, sealedSize)}, nil
}

func (b *bodyWriter) flush(last bool) error {
	if b.counter == math.MaxUint64 { // 2^88 sınırından çok önce, sıkı taraftan
		return errors.New("gövde sayacı taştı")
	}
	var n [chacha20poly1305.NonceSize]byte
	chunkNonce(&n, b.counter, last)
	b.out = b.aead.Seal(b.out[:0], n[:], b.buf, nil)
	b.counter++
	b.buf = b.buf[:0]
	_, err := b.w.Write(b.out)
	return err
}

func (b *bodyWriter) Write(p []byte) (int, error) {
	if b.closed {
		return 0, errors.New("yazıcı kapalı")
	}
	if b.err != nil {
		return 0, b.err
	}
	total := 0
	for len(p) > 0 {
		if len(b.buf) == chunkSize {
			if err := b.flush(false); err != nil {
				b.err = err
				return total, err
			}
		}
		k := copy(b.buf[len(b.buf):chunkSize], p)
		b.buf = b.buf[:len(b.buf)+k]
		p = p[k:]
		total += k
	}
	return total, nil
}

func (b *bodyWriter) Close() error {
	if b.closed {
		return errors.New("yazıcı zaten kapatıldı")
	}
	b.closed = true
	if b.err != nil {
		return b.err
	}
	if err := b.flush(true); err != nil {
		b.err = err
		return err
	}
	return nil
}

type bodyReader struct {
	br      *bufio.Reader
	aead    cipher.AEAD
	raw     []byte
	plain   []byte
	pos     int
	counter uint64
	done    bool
	err     error
}

// NewBodyReader doğrulanmış düz metni verir; her bozulma ErrOpen'dır.
func NewBodyReader(r io.Reader, fileKey [KeySize]byte) (io.Reader, error) {
	aead, err := newBodyAEAD(fileKey)
	if err != nil {
		return nil, err
	}
	return &bodyReader{
		br:   bufio.NewReaderSize(r, 4096),
		aead: aead,
		raw:  make([]byte, sealedSize),
	}, nil
}

func (b *bodyReader) next() error {
	n, err := io.ReadFull(b.br, b.raw)
	last := false
	switch {
	case err == nil:
		if _, perr := b.br.Peek(1); perr != nil {
			if perr != io.EOF {
				return perr
			}
			last = true
		}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		if n < tagSize {
			return ErrOpen
		}
		last = true
	default:
		return err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	chunkNonce(&nonce, b.counter, last)
	pt, oerr := b.aead.Open(b.plain[:0], nonce[:], b.raw[:n], nil)
	if oerr != nil {
		return ErrOpen
	}
	if len(pt) == 0 && b.counter > 0 {
		return ErrOpen
	}
	b.plain = pt
	b.pos = 0
	b.counter++
	b.done = last
	return nil
}

func (b *bodyReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	for b.pos >= len(b.plain) {
		if b.done {
			b.err = io.EOF
			return 0, io.EOF
		}
		if err := b.next(); err != nil {
			b.err = err
			b.plain = b.plain[:0]
			b.pos = 0
			return 0, err
		}
	}
	n := copy(p, b.plain[b.pos:])
	b.pos += n
	return n, nil
}
