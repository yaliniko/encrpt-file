# agj — Teknik Şartname (v1)

Bu belge "Dosya Şifreleyici (.agj) — Tasarım Planı.md" belgesinin uygulanabilir halidir.
Tasarım planı NEDEN'i, bu belge NASIL'ı anlatır. Çelişki olursa bu belge geçerlidir;
bu belgede olmayan bir karar gerekirse uydurma, raporunda "açık soru" olarak yaz.

## 0. Genel kurallar

- Dil: Go. Modül adı: `agj`. Hedef: `GOOS=windows GOARCH=amd64` tek exe (`agj.exe`).
  Testler Linux'ta (Docker içinde) koşar; Windows'a özel kod `//go:build windows` ile ayrılır,
  Linux karşılığı `//go:build !windows` ile yazılır.
- Yerelde Go kurulu DEĞİL. Her derleme/test Docker ile: kökteki `Dockerfile` ve `Makefile`.
- Kendi kriptografi algoritması yazılmaz. İzinli kütüphaneler: Go standart kütüphanesi
  (`crypto/ecdh`, `crypto/hkdf`, `crypto/sha256`, `crypto/rand`, `archive/tar` ...),
  `golang.org/x/crypto` (argon2, chacha20poly1305), `golang.org/x/term`, `golang.org/x/sys`,
  `golang.org/x/text/unicode/norm`. Başka bağımlılık eklenmez.
- Rastgelelik yalnızca `crypto/rand`.
- Ağ yok, kalıcılık yok, arka plan süreci yok, kayıt defteri yok, başka program başlatılmaz.
- Ekrana hiçbir zaman gerçek dosya/klasör adı basılmaz. Hata mesajları da dahil
  (Go'nun `*os.PathError` gibi hataları yol içerir: kullanıcıya gösterilmeden önce sadeleştirilir).
- Mesajlar Türkçe ve Türkçe karakterli. (Go, Windows konsoluna WriteConsoleW ile yazar; sorun olmaz.)

## 1. Sabitler (`internal/config`)

| Ad | Değer |
|---|---|
| Uzantı | `.agj` |
| Parça boyutu (düz metin) | 65536 bayt |
| Argon2id v1 | bellek 1 GiB (1048576 KiB), 2 tur, 4 iş parçacığı, anahtar 32 bayt |
| Tuz | 16 bayt |
| Zaman aşımı | 10 dakika, uyarı bitişten 1 dakika önce, uzatma +10 dakika |
| Geçici klasör öneki | `agj-` (ardından 16 hex rastgele karakter) |
| Kurtarma açık anahtar dosyası | exe ile aynı klasörde `kurtarma.pub` |

Argon2 ayarları bir "bilinen ayarlar listesi" olarak tutulur (şimdilik tek eleman: v1).
Testler küçük ayarlar kullanabilsin diye format paketi ayarları parametre olarak alır.

## 2. Dosya biçimi

```
dosya  = başlık_kopyası ‖ başlık_kopyası ‖ gövde      (iki kopya bayt bayt aynı)
başlık_kopyası (192 bayt):
  tuz              16   rastgele
  parola_kutusu    72   = nonce(24) ‖ XChaCha20-Poly1305(KEK, nonce, dosya_anahtarı(32), AD="agj1-parola")  [32+16]
  kurtarma_kutusu 104   = geçici_açık(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(RK, nonce, dosya_anahtarı(32), AD="agj1-kurtarma") [32+16]
gövde = parça_0 ‖ parça_1 ‖ ... ‖ parça_n   (gövde başlangıcı = 384. bayt)
```

- Dosyanın başında sihirli işaret, sürüm baytı ya da düz metin YOK.
- `KEK = Argon2id(NFC(parola), tuz, ayarlar)`.
- `dosya_anahtarı`: her gövde şifrelemesinde yeni, 32 rastgele bayt. Aynı dosya anahtarıyla
  iki farklı gövde ASLA şifrelenmez (hızlı parola değişikliği gövdeye dokunmadığı için istisna değildir).
- **Kurtarma kutusu**: `geçici = X25519 yeni anahtar çifti`, `ortak = ECDH(geçici_gizli, kurtarma_açık)`
  (sonuç tamamen sıfırsa hata). `RK = HKDF-SHA256(ikm=ortak, salt=geçici_açık‖kurtarma_açık, info="agj v1 kurtarma kutusu", 32)`.
  Yazarken `geçici_açık`ın son baytının en üst biti rastgele yapılır (dışarıdan daha rastgele görünsün);
  okurken bu bit sıfırlanır ve hem ECDH'de hem HKDF salt'ında sıfırlanmış hali kullanılır.
- Kurtarma anahtarı kurulmamışsa kurtarma kutusu 104 rastgele bayttır.
- **Gövde**: `gövde_anahtarı = HKDF-SHA256(ikm=dosya_anahtarı, salt=yok, info="agj v1 govde", 32)`.
  Her parça: `ChaCha20-Poly1305(gövde_anahtarı, nonce, düz_parça, AD=yok)`.
  `nonce (12 bayt) = 11 baytlık büyük-endian sayaç ‖ son_bayrak` (son parça 0x01, diğerleri 0x00).
  Son olmayan her parça tam 65536 bayt düz metindir; son parça 1..65536 bayt.
  (Düz metin hiçbir zaman boş değildir, çünkü meta veri ile başlar.)
  Okuyucu bir parçayı okuduktan sonra arkasında veri varsa son_bayrak=0, dosya sonuysa son_bayrak=1 ile doğrular.
  Doğrulanmamış hiçbir bayt okuyucudan dışarı verilmez. Kırpma, parça yer değiştirme, ek veri: hata.
- **Açma sırası**: her bilinen ayar seti için, her farklı başlık kopyası için KEK türet (aynı tuz için
  tekrar türetme) ve parola kutusunu açmayı dene. Hiçbiri açılmazsa tek bir belirsiz hata:
  `ErrOpen` ("Dosya açılamadı: parola yanlış ya da dosya bozuk."). Bozuk dosya, yanlış parola,
  çok kısa dosya, gövde doğrulama hatası: hepsi aynı hata.
- **Gövde düz metni (payload)**:
  ```
  tür       1 bayt   0x01 = tek dosya, 0x02 = klasör
  ad_uzunl  2 bayt   büyük-endian
  ad        UTF-8    yalnızca taban ad (yol ayırıcı yok, "." ve ".." değil, 1..1024 bayt)
  içerik    geri kalan her şey
  ```
  Tek dosya: içerik = dosyanın baytları. Klasör: içerik = `archive/tar` akışı (PAX biçimi, UTF-8 adlar),
  yollar klasörün kendisine göre görelidir, yalnızca normal dosyalar ve klasörler (sembolik bağlar atlanır),
  değiştirilme zamanları korunur. Açarken: mutlak yol, `..`, sürücü harfi, ters bölü ile kaçış — hepsi hata.
- **Çıktı adı**: şifreli dosyanın adı orijinal adı ele vermez: 8 rastgele küçük hex + `.agj`
  (ör. `3fa91c0e.agj`), kaynakla aynı klasöre yazılır. Kullanıcı sonradan istediği gibi yeniden adlandırabilir.

## 3. Kurtarma anahtarı

- 12 kelime = BIP39 İngilizce listesi (2048 kelime), 128 bit entropi + 4 bit sağlama.
  Liste `internal/recovery/english.txt` olarak `embed` ile gömülür; dosya resmi kaynaktan
  (github.com/bitcoin/bips, `bip-0039/english.txt`) alınır, SHA-256'sı
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` olmalı (testte doğrulanır).
- `kurtarma_gizli = HKDF-SHA256(ikm=entropi(16), salt=yok, info="agj v1 kurtarma x25519", 32)` → X25519 gizli anahtar.
- `kurtarma.pub` biçimi: tek satır, `agj-kurtarma-1 ` + 64 küçük hex karakter + `\n`.
- Parmak izi: `SHA-256(açık_anahtar)` ilk 8 bayt, büyük harf hex, 4'lü gruplar: `1A2B-3C4D-5E6F-7A8B`.
- Kelime girişi: boşluklarla ayrılmış 12 kelime, büyük/küçük harf ve fazla boşluk tolere edilir.
  Listede olmayan kelime ya da sağlama hatası açık ve ayrı bir mesaj verir ("kelime N listede yok" /
  "kelimelerden biri yanlış yazılmış") — bu bir güvenlik bilgisi taşımaz.

## 4. Paket yapısı ve sınırlar

```
cmd/agj/main.go            yalnızca app.Run(os.Args) çağırır
internal/config            sabitler
internal/format            başlık, kutular, gövde akışı, açma/oluşturma (diskle değil, io ile çalışır)
internal/recovery          BIP39, anahtar türetme, kurtarma.pub okuma/yazma, parmak izi
internal/pack              dosya/klasör ↔ payload akışı, tar, yol güvenliği, ağaç özeti (değişiklik tespiti)
internal/console           parola okuma (eko kapalı), satır okuma, evet/hayır, sürüklenen yolun tırnaklarını temizleme
internal/workspace         geçici klasör, artık tarama/temizlik, atomik yazma (yan dosya + fsync + rename), silme
internal/app               akışlar: şifrele, çözme oturumu, parola değiştir (hızlı/tam), kurtarma ile aç,
                           kurtarma kutusunu yenile, anahtar üret, menü
```

Her paket kendi testleriyle gelir (`go test ./...` Docker içinde yeşil olmalı).

## 5. Konsol

- Parola Windows'ta `ReadConsoleW` ile okunur (eko kapalı, UTF-16 → UTF-8), Linux'ta `x/term.ReadPassword`.
  Sonra NFC normalizasyonu. Boş parola reddedilir. Şifrelerken iki kez sorulur; eşleşmezse tekrar sorulur.
- Sürüklenen yol: baştaki/sondaki boşluk ve çift tırnak temizlenir.

## 6. Akışlar (`internal/app`)

**Açılış (her çalıştırmada)**: `kurtarma.pub` varsa parmak izini göster, yoksa
"Kurtarma anahtarı kurulmamış" uyarısı. Geçici klasörde `agj-` önekli artıkları bulup silmeye çalış;
bulunduysa uyar (sayı ile, ad olmadan). Program sonunda "Kapatmak için Enter" bekle.

**Argümanlar**: 0 argüman → menü. 2+ argüman → "Tek seferde tek dosya ya da klasör bırakın.", hiçbir işlem yapılmaz.
1 argüman → klasörse şifrele; `.agj` uzantılı dosyaysa çözme oturumu; diğer dosyada tek soru:
"Şifrele (s) / Çöz (c)?".

**Şifrele**: parola ×2 → yan dosyaya (`.tmp` sonekli rastgele ad, aynı klasör) yaz → fsync →
yan dosyayı baştan sona açıp doğrula (payload SHA-256'sı yazılanla aynı mı) → yeniden adlandır →
orijinali sil (klasörse tamamen). Herhangi bir adım başarısızsa: yan dosyayı sil, orijinale DOKUNMA.

**Çözme oturumu**:
1. Parola → başlığı aç (dosya anahtarı ve KEK bellekte tutulur).
2. `os.TempDir()` altında `agj-<16hex>` klasörü; payload oraya açılır (adıyla). Hata olursa klasör silinir.
3. Ağaç özeti (SHA-256) alınır. Ekrana: "Hazır. Klasör: <geçici klasör yolu>" (dosya adı değil),
   "Bitirmek için Enter, süreyi uzatmak için u yazıp Enter."
4. Zaman aşımı: 10 dk; 1 dk kala uyarı; `u` → +10 dk. Enter ya da süre dolunca bitir.
5. Bitirirken: ağaç özeti değiştiyse aynı parola (aynı tuz ve KEK), YENİ dosya anahtarı ve mevcut
   `kurtarma.pub` ile yeniden şifrele → yan dosya + doğrula + rename ile .agj'nin yerine koy.
   Sonra geçici klasörü sil. Silinemezse (dosya kilitli) "Dosyayı kapatın" uyarısı, 3 sn'de bir yeniden dene;
   bu sırada süre dolsa bile düz dosyayı ZORLA silme.

**Menü** (argümansız): 1) Kurtarma anahtarı üret 2) Parola değiştir (hızlı) 3) Parola değiştir (tam yeniden şifreleme)
4) Kurtarma cümlesiyle aç ve yeni parola belirle 5) Kurtarma kutusunu yenile 0) Çıkış.
Yol gereken yerde: "Dosyayı bu pencereye sürükleyip Enter'a basın."

- **Anahtar üret**: `kurtarma.pub` varsa "üzerine yazmak için evet yazın". 12 kelimeyi numaralı göster,
  kullanıcıdan rastgele seçilmiş 3 kelimeyi tekrar yazmasını iste, doğruysa `kurtarma.pub` yaz,
  parmak izini göster ("bunu da kâğıda yazın"). Kelimeler başka hiçbir yere yazılmaz.
- **Hızlı parola değiştir**: eski parola → yeni parola ×2 → yeni tuz, yeni KEK, yeni parola kutusu;
  dosya anahtarı ve kurtarma kutusu aynen; gövde baytları kopyalanır; atomik değiştirme.
- **Tam yeniden şifreleme**: eski parola → yeni parola ×2 → yeni dosya anahtarı, gövde baştan, kurtarma kutusu
  mevcut `kurtarma.pub` ile yeniden; atomik değiştirme.
- **Kurtarma ile aç**: 12 kelime → kurtarma kutusu → yeni parola ×2 → hızlı değiştirme gibi yeni parola kutusu.
- **Kurtarma kutusunu yenile**: parola → mevcut `kurtarma.pub` ile yeni kurtarma kutusu; atomik değiştirme.

## 7. Derleme

- `Dockerfile` çok aşamalı: `test` aşaması `go vet ./...` + `go test ./...`; `build` aşaması
  `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o /out/agj.exe ./cmd/agj`;
  `export` aşaması (`FROM scratch`) yalnızca exe'yi içerir, `docker build --output` ile `dist/` klasörüne alınır.
- Kod gizleyici, UPX, `-H windowsgui` YOK.
- Go imajı tam sürüm etiketiyle sabitlenir (ör. `golang:1.xx.y-bookworm`).
- `Makefile` hedefleri: `test`, `build`, `tidy` (go.mod/go.sum'u konteyner içinde günceller).
