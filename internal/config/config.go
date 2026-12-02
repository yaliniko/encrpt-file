// Package config agj'nin tüm sabitlerini barındırır (SPEC §1).
package config

import (
	"time"
)

const (
	// Extension şifreli dosya uzantısıdır.
	Extension = ".agj"
	// ChunkSize düz metin parça boyutudur (bayt).
	ChunkSize = 65536
	// SaltSize Argon2 tuz uzunluğudur (bayt).
	SaltSize = 16

	// TimeoutDuration çözme oturumu zaman aşımıdır.
	TimeoutDuration = 10 * time.Minute
	// WarnBefore bitişten bu kadar önce uyarılır.
	WarnBefore = 1 * time.Minute
	// ExtendDuration her uzatmada eklenen süredir.
	ExtendDuration = 10 * time.Minute

	// TempPrefix geçici klasör önekidir (ardından 16 hex karakter gelir).
	TempPrefix = "agj-"
	// RecoveryPubFile kurtarma açık anahtar dosyasının adıdır (exe ile aynı klasörde).
	RecoveryPubFile = "kurtarma.pub"
)

// Argon2Params Argon2id ayarlarını tutar.
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	KeyLen    uint32
}

// Argon2V1 v1 ayarlarıdır: 1 GiB bellek, 2 tur, 4 iş parçacığı, 32 bayt anahtar.
var Argon2V1 = Argon2Params{MemoryKiB: 1048576, Time: 2, Threads: 4, KeyLen: 32}

// KnownArgon2 açma sırasında sırayla denenen bilinen ayarlardır.
var KnownArgon2 = []Argon2Params{Argon2V1}
