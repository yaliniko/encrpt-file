# Dosya Şifreleyici (.agj) — Tasarım Planı

Nov 30, 2026 · @Yalın

## Amaç ve tehdit modeli

Kişisel kullanım için, USB'den çalışan ve okul bilgisayarlarında meraklı gözlere karşı dosyaları koruyan bir şifreleyici.

- **Koruma hedefi:** USB'deki dosyalar, okulda bilgisayarın başındaki meraklılar ve USB kaybı karşısında okunamasın.
- **İkinci kilit yok:** USB çoğu zaman sahibinde olduğu için ikinci kilit (anahtar dosyası, TOTP vb.) kullanılmıyor. Bunun bedeli: parolayı gören biri USB'yi ya da bir yedeği de ele geçirirse dosyaları açabilir. Böyle bir şüphede parola değiştirilir ve yedekler yenilenir.
- **Asıl risk:** Kullanıcı kalktıktan sonra bilgisayarda kalan izler (çözülmüş dosya, geçici klasör, son kullanılanlar). Plandaki öncelik buna göre iz bırakmama.
- **Kapsam dışı:** Okul bilgisayarındaki keylogger ya da BT izlemesi. Hiçbir parola buna karşı tek başına yetmez.

## Teknik tercihler

Araç Go ile yazılan, kurulum gerektirmeyen tek bir exe olacak; arayüz yok, klasör ya da dosya exe'ye sürüklenip bırakılıyor.

- **Dil:** Go. Exe küçük ve bağımsız, şifreleme kütüphaneleri (Argon2, AES-GCM, ChaCha20, X25519) hazır.
- **Girdi:** tek dosya ya da klasör. Klasör tek pakete çevrilir, böylece dosya adları ve yapı şifreli kısmın içinde gizlenir. Birden fazla dosya ya da klasör aynı anda sürüklenirse araç hiçbir işlem yapmaz; tek seferde tek öğe bırakılması gerektiğini söyleyip kapanır.
- **Uzantı:** şifreli dosyalar `.agj` uzantılı. Uzantı tanıdığıysa araç otomatik çözer, tanıdık değilse tek bir soru sorar: şifrele mi, çöz mü? Klasör her zaman şifrelenir.
- **Uzantı ayarı:** `.agj` araca tek bir ayar olarak gömülür, ileride değiştirilebilir.
- **Parola:** şifrelerken iki kez sorulur, yazım hatasıyla kendi dosyasına kilitlenmeyi önler. Ekranda görünmez.

## Şifreleme ve dosya yapısı

Dosya dışarıdan bakınca baştan sona rastgele veri gibi görünmeli; içeride her şey düzenli ve doğrulanabilir olmalı. Kendi şifreleme algoritması yazılmaz, hazır ve denenmiş olanlar kullanılır.

- **Anahtar türetme:** Parola Argon2id ile (kasten yavaş ve bellek isteyen) anahtara çevrilir. v1 ayarları: 1 GB bellek, 2 tur, 4 iş parçacığı, her dosyaya rastgele 16 baytlık tuz, 32 baytlık anahtar. Okul bilgisayarlarında 32 GB bellek var, 1 GB rahat karşılanır. Hedef, parola başına yaklaşık 1-2 saniye. İlk denemede 3 saniyeyi geçerse bellek 512 MB'a indirilir; ayar sürüm sabitlenmeden önce kesinleşir. Aynı ayar dosyayı açacak her bilgisayarda (ev dahil) gerektiği için hepsinde en az 1 GB boş bellek olmalı.
- **Şifreleme:** AES-GCM ya da ChaCha20-Poly1305, veri parça parça. Büyük dosyalar belleğe sığmak zorunda değil.
- **Parça güvenliği:** Her parçanın sıra numarası ve “son parça mı” bilgisi doğrulamaya katılır. Dosya sondan kırpılırsa ya da parçalar yer değiştirirse araç hata verir.
- **Zarf yöntemi:** Dosya, rastgele üretilmiş bir dosya anahtarıyla şifrelenir. Bu anahtar başlıkta iki kutuya konur: biri günlük parolayla, biri kurtarma anahtarıyla açılır.
- **Meta veri:** Dosya adı, dosya/klasör bilgisi ve boyut açıkta durmaz, şifreli kısmın ilk parçasında saklanır.
- **İpucusuz hata:** Başta tanıtıcı işaret yok. Yanlış parola ile bozuk dosya aynı belirsiz hatayı verir.
- **Sürüm:** v1 ayarları araca gömülür. İleride ayar değişirse araç bilinen birkaç ayarı sırayla dener.

## Parola yönetimi ve kurtarma

Günlük parolayı değiştirmenin iki yolu var ve parola unutulursa tek bir kurtarma anahtarı tüm dosyaları açabilir.

**Parola değiştirme (tek komut, iki mod)**

- **Hızlı değiştirme:** Sadece başlıktaki parola kutusu yenilenir, dosyanın geri kalanına dokunulmaz. Saniyeler sürer. Yeni dosya önce yan tarafa yazılır, başarılı olunca eskisinin yerine konur, yarıda kesilirse veri kaybolmaz.
- **Tam yeniden şifreleme:** Yeni dosya anahtarı üretilir, tüm veri baştan şifrelenir. Parolanın gerçekten ele geçtiğinden şüphelenilen durumlar için.
- **Neden iki mod:** Hızlı modda dosya anahtarı aynı kalır. Eski parolayı ve eski dosyanın bir kopyasını elinde tutan biri yeni dosyayı da açabilir.

**Kurtarma anahtarı (SSH gibi çift anahtar)**

- **Açık anahtar:** Gizli değil, exe'nin yanındaki küçük bir dosyada (`kurtarma.pub`) durur. Her dosyanın anahtarı bununla kurtarma kutusuna kilitlenir. Araç kurtarma anahtarının kendisini hiç bilmez.
- **Gizli anahtar:** 12 kelimelik İngilizce kelime cümlesi (standart 2048 kelimelik liste, sağlama değerli). Sadece kâğıtta, evde. Tek başına her dosyayı açar. Kaybedilirse kurtarma yolu yok, günlük parola yine çalışır.
- **12 kelime yeterli:** Kullandığımız eğrinin (X25519) gerçek güvenliği yaklaşık 128 bit. Anahtar çifti bu 12 kelimeden türetilir.
- **İlk kullanım:** Anahtar çifti evde, bir kerelik bir komutla üretilir: araç 12 kelimeyi bir kez ekranda gösterir ve açık anahtarı dosyaya yazar. Ancak bundan sonra şifreleme yapılır. Kurulmadan önce şifrelenen dosyaların kurtarma kutusu olmaz.
- **Yenileme:** Parolayla açıp yeni açık anahtarla kutuyu yenileyen bir komut, eski anahtar şüpheli hale gelirse kullanılır.
- **Saklama:** Numaralı yaz, mümkünse iki kopyayı iki ayrı yerde tut. Fotoğrafını çekme, telefona ya da buluta kaydetme.
- **Parmak izi:** Açık anahtar dosyası, başkasının anahtarıyla değiştirilebilir. Bu yüzden araç başlarken açık anahtarın kısa bir parmak izini gösterir; kullanıcı bunu kâğıda yazdığı parmak iziyle karşılaştırır.

**Orijinal dosya:** Şifreli dosya yazılıp doğrulandıktan sonra, geri dönüşüm kutusuna gitmeden silinir. Flash bellekte silinen veri fiziksel olarak kalabildiği için şifreleme evde, dosya USB'ye konmadan önce yapılır; USB'ye yalnızca `.agj` dosyaları gider. USB'de daha önce düz halde dosya durduysa USB tam (hızlı olmayan) biçimlendirmeden geçirilir. Bu bile flash bellekte kalıntı kalmamasını tam garanti etmez.

## İz bırakmama

Çözülen dosyanın bilgisayarda kalma süresi kısa ve kontrollü olmalı. Açacak program (Word, resim görüntüleyici...) bir dosya yolu istediği için dosya bir süre düz halde diskte duracak; amaç bu anı kısa ve izsiz tutmak.

1. Araç, rastgele adlı bir geçici klasör açar ve dosyayı oraya çözer.
2. Araç “hazır” der ve bekler. Dosyayı kullanıcı kendisi açar, araç hiçbir program başlatmaz.
3. Bir tuşa basılınca: dosya değiştiyse güvenli şekilde geri şifrelenir, sonra geçici klasör geri dönüşüm kutusuna gitmeden silinir.

- **Zaman aşımı:** Varsayılan 10 dakika, ayar olarak değiştirilebilir. Süre dolmadan yaklaşık bir dakika önce araç uyarır, bir tuşla süre uzatılır. Kimse tuşa basmazsa her şey kendiliğinden temizlenir.
- **Dosya açıkken:** Word gibi bazı programlar açık dosyayı kilitler ve Windows kilitli dosyayı silmeye izin vermez. Bu durumda araç düz dosyayı silmez (değişiklikler kaybolmasın), “dosyayı kapat” diye uyarıp birkaç saniyede bir yeniden dener. Not Defteri ve birçok resim görüntüleyici dosyayı kilitlemez; araç bunların açık olduğunu anlayamaz. Bu yüzden tuşa basmadan ya da süre dolmadan önce dosyayı kaydedip programı kapatmak kullanıcının işidir, kaydedilmemiş değişiklikler kaybolur.
- **Yarıda kesilme:** Araç kapanırsa ya da USB çıkarılırsa düz dosya geride kalır. Geçici klasörün adı rastgeledir ama sabit bir önekle başlar; araç bir sonraki açılışta bu önekle başlayan artıkları bulup temizler ve başlarken uyarır. Bu yalnızca aynı bilgisayarda işe yarar: araç sonra başka bir bilgisayarda açılırsa artık ilk bilgisayarda kalır.
- **Nereye çözülür:** USB'ye değil, bilgisayarın geçici klasörüne. Flash bellekte silinen veri fiziksel olarak kalabilir. Okul bilgisayarlarında yeniden başlatmada sıfırlayan bir koruma varsa bu bir artı, okulda gözlemlenecek.
- **Silme şekli:** Geri dönüşüm kutusunu atlayarak doğrudan silinir. Üzerine rastgele veri yazmak sabit disklerde işe yarar, flash/SSD'de çok az.
- **Ekran:** Mesajlar nötr olur, gerçek dosya adı ekrana basılmaz.
- **Bilinen sınır:** Dosyayı açan programın bıraktığı izler (son kullanılanlar, küçük resim önbelleği) araç tarafından temizlenemez.

## Yedekleme ve güvenlik yazılımı

Şifreli dosyaların yedeği her yere güvenle konabilir, çünkü başkası okuyamaz. Araç ise fidye yazılımına benzemeyecek şekilde tasarlanır.

**Yedekleme (kullanıcının tarafı)**

- Şifreli dosyaların yedeği evde ya da bulutta tutulur. USB bozulursa ya da kaybolursa bir kopya kalır.
- Başlık küçük ve kritik: bir bayt bozulursa dosya açılmaz. Bu yüzden yedek şart, başlığı dosyada iki kez saklamak da ucuz bir ek sigorta.
- Aracın exe'si ve kaynak kodunun da evde bir kopyası olur.
- Parola değişince eski yedekler eski parolayla açılmaya devam eder. Parolanın ele geçtiği şüphesinde yedekler de yenilenir ya da silinir.

**Yanlış alarmdan kaçınma**

Şifreleyip orijinali silen her araç davranış olarak fidye yazılımına benzeyebilir. Tespiti atlatmaya çalışılmaz, ama davranış sıkıcı ve şeffaf tutulur:

- Araç sadece sürükleyip bırakılan yola dokunur, disk taramaz.
- Her işlem parola gerektirir, tamamen etkileşimlidir.
- Ağ yok, kalıcılık yok, arka planda bekleme yok.
- Standart `go build` ile derlenir. Kod gizleyici ve exe sıkıştırıcı (UPX gibi) kullanılmaz, yanlış alarmı artırır.
- Önce evdeki Windows Defender'da, sonra mümkün olan en erken aşamada okul bilgisayarında denenir.
- Alarm verirse yanlış alarm bildirim sayfasından dosya gönderilir.
- Bunlar garanti değil. Okulun güvenlik yazılımı engellerse aracı gizlemeye çalışılmaz, okul kuralına ve BT'ye bakılır.

## Hata mesajları ve test planı

Hata mesajlarının kuralı ve test grupları belli; ayrıntılı test planı bu belgenin ardından hazırlanacak.

**Hata mesajları**

- **Gizlenenler:** Yanlış parola ve bozuk dosya aynı belirsiz mesajı verir.
- **Açık söylenenler:** Dosya bulunamadı, disk dolu, izin yok, dosya başka programda açık. Bunlar güvenlik bilgisi taşımaz.
- **Konsol:** Windows komut penceresi Türkçe karakterleri bozabilir. Mesajlar ASCII'ye uygun yazılır ya da pencere ayarı araçta düzeltilir. Mesajlarda dosya adı basılmaz.

**Test grupları**

- **Gidiş-dönüş:** Şifrele, çöz, özet değeriyle orijinali karşılaştır. Tek dosya ve klasör.
- **Uç boyutlar:** 0 bayt, 1 bayt, tam parça sınırı, belleğe sığmayacak büyüklükte dosya.
- **Bozuk girdiler:** Yanlış parola, bir bayt değişmiş dosya, sondan kırpılmış dosya, yer değiştiren parçalar. Hepsinde hata, asla yanlış içerik.
- **Kesinti (en kritik):** İşlem sırasında zorla sonlandırma ya da USB çıkarma. Orijinal sağlam kalmalı, yarım şifreli dosya “tamam” görünmemeli.
- **Klasör tuhaflıkları:** Boş klasör, iç içe klasörler, boşluklu ve Türkçe karakterli adlar, çok uzun yollar, salt okunur ve gizli dosyalar.
- **Kurtarma ve parola:** 12 kelimeyle açma, bir kelimeyi yanlış yazma (sağlama), hızlı değiştirmede dosya gövdesinin değişmediği, tam yeniden şifrelemede değiştiği.
- **İz kontrolü:** İş bitince geçici klasör gerçekten boş ve silinmiş mi. Zaman aşımı ve dosya açıkken silme davranışı.
- **Gerçek ortam:** Tümü okul bilgisayarında da denenir; antivirüs uyarısı ihtimali erken gözlemlenir.
