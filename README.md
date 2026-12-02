# agj - Dosya Şifreleyici

USB bellekten çalışan, kurulum gerektirmeyen tek bir Windows programı (`agj.exe`).
Dosya ya da klasörü programın üzerine sürükleyip parola girerek şifrelersiniz; şifreli dosya `.agj` uzantılı olur.

## Ne korur, ne korumaz

**Korur:**

- USB'deki dosyaları, USB'yi bulan ya da alan kişinin okumasını engeller.
- Bilgisayar başında bırakılan dosyanın, parolasını bilmeyen kişi tarafından açılmasını engeller.
- Şifreli dosyanın içindeki dosya adı, klasör yapısı ve içerik görünmez.
- Dosya değiştirilmişse ya da kırpılmışsa, araç hata verir; yanlış içerik göstermez.

**Korumaz veya sınırlıdır:**

- **Keylogger ve BT izlemesi:** Ortak kullanılan bir bilgisayarda parolanızı tuş vuruşlarından ya da izleme yazılımından okuyan biri varsa hiçbir parola bunu engellemez.
- **Açan programın izleri:** Çözülen dosyayı açan program son kullanılanlar listesi ya da küçük resim önbelleği bırakabilir. Araç bunları silemez.
- **Flash bellekte silinen veri:** Silinen veri flash bellekte fiziksel olarak kalabilir. Bu yüzden şifreleme, dosya USB'ye konmadan önce evde yapılmalıdır.
- **Dosya boyutu:** Şifreli dosyanın boyutu kabaca görünür.
- **Parola sızması:** Parolayı gören biri USB'yi ya da bir yedeği ele geçirirse dosyaları açabilir. Böyle bir şüphe varsa parolayı değiştirin ve yedekleri yenileyin.
- **Açık bırakılan dosya:** Dosya düz halde diskte durur. Süre dolmadan ya da Enter'a basmadan önce kaydetmeden programı kapatırsanız değişiklikler kaybolur.

## Kullanım

### Şifreleme

1. Dosyayı ya da klasörü `agj.exe`'nin üzerine sürükleyin.
2. Parolayı iki kez yazın. Ekranda görünmez.
3. Şifreli dosya, kaynakla aynı klasörde rastgele adla oluşur (ör. `3fa91c0e.agj`).
4. Orijinal dosya silinir. Klasörse tamamen silinir.

- Tek seferde tek öğe bırakın. Birden fazla öğe bırakılırsa araç şu mesajı verir ve hiçbir işlem yapmaz:
  `Tek seferde tek dosya ya da klasör bırakın.`
- Parolalar eşleşmezse `Parolalar eşleşmedi.` yazılır ve parola yeniden sorulur.
- Şifreleme sırasında `Anahtar hazırlanıyor...` yazılır. Bu adım birkaç saniye sürer.

### Açma

1. `.agj` dosyasını `agj.exe`'nin üzerine sürükleyin.
2. Parolayı yazın.
3. Araç geçici bir klasör yolu gösterir:
   `Hazır. Klasör: <geçici klasör yolu>`
4. Dosyayı kendiniz, o klasörden açın. Araç hiçbir program başlatmaz.
5. Bitirmek için Enter'a basın. Süreyi uzatmak için `u` yazıp Enter'a basın.

Zaman aşımı ve uyarılar:

- Varsayılan süre 10 dakikadır. `u` her seferinde 10 dakika ekler.
- Bitişe 1 dakika kala ekrana `Süre dolmak üzere: 1 dakika. Uzatmak için u yazıp Enter.` yazılır.
- Süre dolunca `Süre doldu.` yazılır ve araç kapanmaya başlar.
- Dosyada değişiklik yaptıysanız araç bitirirken dosyayı otomatik olarak yeniden şifreler ve `Değişiklikler şifrelenerek kaydedildi.` yazar.
- Dosya başka bir programda açıksa silinmez. Araç şunu yazar ve bekler:
  `Dosya başka bir programda açık. Lütfen kapatın; 3s sonra tekrar denenecek.`
- Geçici dosyalar silinince `Geçici dosyalar silindi.` yazılır.

> Önemli: Word gibi bazı programlar açık dosyayı kilitler. Not Defteri ve birçok resim görüntüleyici kilitlemez; araç bunların açık olduğunu anlayamaz. Kaydedilmemiş değişiklikleri kaybetmemek için dosyayı kaydedip programı kapatmak sizin işinizdir.

### Menü

`agj.exe`'yi çift tıklayarak menüyü açın:

```
1) Kurtarma anahtarı üret
2) Parola değiştir (hızlı)
3) Parola değiştir (tam yeniden şifreleme)
4) Kurtarma cümlesiyle aç ve yeni parola belirle
5) Kurtarma kutusunu yenile
0) Çıkış
```

- **1) Kurtarma anahtarı üret:** İlk kurulumda bir kez yapın. Bkz. "Kurtarma anahtarı" bölümü.
- **2) Parola değiştir (hızlı):** Günlük parolayı değiştirmek için kullanın. Dosyanın gövdesine dokunmaz, saniyeler sürer. Dosya anahtarı aynı kalır.
- **3) Parola değiştir (tam yeniden şifreleme):** Parolanın ele geçtiğinden şüphelendiğiniz durumda kullanın. Yeni bir dosya anahtarı üretir ve dosyanın tamamını baştan şifreler.
- **4) Kurtarma cümlesiyle aç ve yeni parola belirle:** Parolayı unuttuysanız 12 kelimeyle dosyayı açıp yeni parola belirlersiniz.
- **5) Kurtarma kutusunu yenile:** Parolayla açıp mevcut `kurtarma.pub` ile kurtarma kutusunu yeniler. Kurtarma anahtarını yeniledikten sonra kullanın.

Hızlı ve tam değiştirme arasındaki fark: hızlı modda eski parolayı ve eski dosyanın bir kopyasını elinde tutan biri, yeni parolanızla da dosyayı açabilir. Bu yüzden parolanın gerçekten ele geçtiğinden şüpheleniyorsanız tam modu seçin.

Menüde yol istendiğinde şu mesaj çıkar:
`Dosyayı bu pencereye sürükleyip Enter'a basın.`

## Kurtarma anahtarı

Parolayı unutursanız dosyalarınızı açabilecek tek yol budur. Kurtarma anahtarı SSH'daki açık ve gizli anahtar mantığıyla çalışır:

- **Açık anahtar:** `kurtarma.pub` dosyasıdır. Her şifreli dosya bu anahtara kilitlenir. Programın yanında durmalıdır.
- **Gizli anahtar:** 12 kelimelik cümledir. Yalnızca kâğıtta, evde saklanır.

Kurulum:

1. Menüden `1) Kurtarma anahtarı üret` seçeneğini seçin. Bu, şifreleme yapmadan önce ilk iş olmalıdır.
2. Ekranda numaralı 12 kelime görünür. Kâğıda sırayla, numaralarıyla yazın. Fotoğrafını çekmeyin, telefona ya da buluta kaydetmeyin.
3. Araç rastgele 3 kelime sorar. Kâğıttan doğru yazın. Yanlışsa `Kelimeler eşleşmedi, anahtar kaydedilmedi.` yazılır ve anahtar kaydedilmez.
4. Doğruysa `Kurtarma anahtarı kaydedildi.` yazılır ve parmak izi gösterilir: `Parmak izi: ... Bunu da kâğıda yazın.`

Saklama ve kontroller:

- Kâğıdın iki kopyasını iki ayrı yerde tutun.
- Her açılışta araç `Kurtarma anahtarı parmak izi: ...` satırını gösterir. Bunu kâğıda yazdığınız parmak iziyle karşılaştırın. Eşleşmezse `kurtarma.pub` başkasının anahtarıyla değiştirilmiş olabilir.
- Kurtarma anahtarı kurulmadan şifrelenen dosyaların kurtarma kutusu olmaz. Açılışta şu uyarı çıkar: `Uyarı: Kurtarma anahtarı kurulmamış; şifrelenen dosyaların kurtarma kutusu olmaz.`
- Kurtarma anahtarı zaten varken yeniden üretirseniz `Kurtarma anahtarı zaten var. Üzerine yazmak için evet yazın:` sorusu gelir. Eski anahtarın kâğıdını atmadan önce, eski dosyaların hâlâ ona bağlı olduğunu unutmayın. Yeni anahtardan sonra eski dosyalar için menüden `5) Kurtarma kutusunu yenile` kullanın.

## Önemli kurallar

- Şifrelemeyi evde yapın. Dosyayı USB'ye koymadan önce şifreleyin.
- USB'ye yalnızca `.agj` dosyaları koyun. USB'de daha önce düz halde dosya durduysa, USB'yi tam (hızlı olmayan) biçimlendirmeden geçirin.
- Şifreli dosyaların yedeğini evde ya da bulutta tutun. Başlık küçük ve kritiktir; bir bayt bozulursa dosya açılmaz. Bu yüzden yedek şarttır.
- `agj.exe`'nin ve kaynak kodun evde bir kopyasını saklayın. `kurtarma.pub` dosyası `agj.exe`'nin yanında durmalıdır.
- Parolayı değiştirdiğinizde eski yedekler eski parolayla açılmaya devam eder. Parolanın ele geçtiğinden şüpheleniyorsanız yedekleri de yenileyin ya da silin.
- Açılış mesajında `!!! UYARI: Kurtarma anahtarı dosyası bozuk ya da okunamıyor. ...` görürseniz şifreleme yapılmaz. Önce `kurtarma.pub` dosyasını onarın ya da yeniden üretin.

## Sık karşılaşılan mesajlar

- `Dosya açılamadı: parola yanlış ya da dosya bozuk.` Yanlış parola ile bozuk dosya bilerek aynı mesajı verir. Önce parolayı doğru yazdığınızdan emin olun.
- `Parola boş olamaz.` Boş parola kabul edilmez.
- `Kurtarma cümlesi doğrulanamadı.` Kurtarma cümlesi 3 denemede de doğrulanamadıysa açılmaz.
- `Aracın kendi klasörü ya da dosyaları şifrelenemez.` Programın kendisi, `kurtarma.pub`, programın bulunduğu klasör ve onu içeren üst klasörler şifrelenmez.
- `Önceki oturumdan kalan N geçici klasör bulundu, M tanesi silindi.` Önceki bir oturum yarıda kesildiyse açılışta bu mesaj çıkar. Silinemeyen klasör bir sonraki açılışta yeniden denenir.
- `Şifreli dosya oluşturuldu ama orijinal silinemedi; elle silin.` Şifreli dosya doğrulanmış ve hazırdır. Orijinali elle silin.

## Derleme (geliştiriciler için)

Yerelde Go kurulu olması gerekmez; derleme Docker ile yapılır.

- Gereksinimler: Docker.
- Testler: `make test` (içinde `go vet ./...` ve `go test ./...` çalışır).
- Derleme: `make build`. Çıktı `dist/agj.exe` dosyasına yazılır.
- Bağımlılıkları güncellemek için: `make tidy`.
- Go imajı sürümü `Makefile` ve `Dockerfile` içinde sabitlidir: `golang:1.26.11-bookworm`.

Derleme `CGO_ENABLED=0 GOOS=windows GOARCH=amd64` ile yapılır. Kod gizleyici, UPX ve `-H windowsgui` kullanılmaz.

## Teknik özet

- **Parola anahtarı:** Argon2id; 1 GiB bellek, 2 tur, 4 iş parçacığı, 32 bayt anahtar, 16 bayt rastgele tuz.
- **Dosya anahtarı:** Her şifrelemede yeni, 32 rastgele bayt.
- **Parola ve kurtarma kutuları:** XChaCha20-Poly1305 ile. Kurtarma kutusu X25519 ve HKDF-SHA256 ile türetilir.
- **Gövde:** 64 KiB parçalar halinde ChaCha20-Poly1305. Her parçanın sırası ve son parça bilgisi doğrulanır; kırpma ya da yer değiştirme hata verir.
- **Başlık:** Aynı başlık iki kez yazılır (toplam 384 bayt).
- **Kurtarma anahtarı:** 12 kelimelik BIP39 İngilizce listesi, 128 bit entropi.
- **Ayrıntı:** Tüm teknik kararlar ve dosya biçimi için [SPEC.md](SPEC.md) dosyasına bakın. Tasarım gerekçeleri için [Dosya Şifreleyici (.agj) — Tasarım Planı.md](Dosya%20Şifreleyici%20(.agj)%20—%20Tasarım%20Planı.md) dosyasına bakın.

## Durum

> **Uyarı:** Program henüz Windows üzerinde elle test edilmedi. Aşağıdakiler denenmeden güvenilmemelidir:
>
> - Sürükle-bırak ile açma ve şifreleme
> - Parolanın ekranda gizli okunması
> - Argon2 süresi (hedef: parola başına yaklaşık 1-2 saniye)
> - Açık (kilitli) dosyanın silinmesinin engellenmesi
> - Pencere kapatma ve Ctrl+C ile kapanmada geçici klasörün temizlenmesi
> - Windows Defender ya da başka antivirüsün uyarısı

Gerçek veriniz için kullanmadan önce bu testleri kendi bilgisayarınızda, önemsiz bir dosyayla yapın.
