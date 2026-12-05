# Cryptr — Tasarım Belgesi

Tarih: 2026-12-04
Durum: Onay bekliyor

## 1. Amaç ve neden

Linux sunucularda her türlü veriyi (veritabanı dosyaları, fotoğraf, video, belge)
şifreleyen, internette dağıtılıp satılacak bir terminal aracı. Amaç: veri çalındığında
(disk, yedek, kopyalanan dosya, kapalı sunucu) saldırgan yalnızca anlamsız bir
karakter/bayt yığını görsün ve neyle, nasıl şifrelendiğini kestiremesin.

Kullanıcının temel kaygısı: ileride bugünkü şifrelemeler (yapay zekâ / kuantum ile)
kırılırsa veri açığa çıkmasın. Tasarımın cevabı **katmanlı şifreleme**: birbirinden
bağımsız anahtarlarla üç katman; saldırganın verilere ulaşmak için hepsini ayrı ayrı
kırması gerekir.

## 2. Hedefler

- Tek bir Go ikili dosyası; herhangi bir Linux'a kopyalanıp çalışır, kurulum gerekmez.
- **Yedek modu:** dosya ve klasörleri tek komutla şifreleme / çözme.
- **Canlı mod:** şifreli klasör bağlama (FUSE). MySQL dahil her program içinde normal
  çalışır, diske yalnızca şifreli veri yazılır.
- Üç katmanlı şifreleme (bkz. §5).
- Çıktıda programı ele veren sabit imza / "magic bytes" bulunmaz.
- Yedek modu çıktısı, kullanıcının istediği gibi sembol-harf-rakam karışık uzun metindir
  (küçük veriler için bile en az 2048 karakter; ayarlanabilir, üst sınır yok).

## 3. Hedef olmayanlar (ilk sürüm)

- Windows / macOS desteği, grafik arayüz.
- Linux çekirdek modülü.
- Klasör bağlıyken (mount) sunucuyu ele geçiren saldırgana karşı koruma — o anda sistem
  veriyi zaten okuyor. Bu her şifreleme ürünü için geçerli bir sınırdır.
- Uygulama katmanından (ör. SQL injection) sızan veriye karşı koruma.
- Resmî sertifikasyon (FIPS vb.).

## 4. Kesinlikle olmaması gerekenler (anti-goals)

- **Veri kaybı.** Bir hata yüzünden dosyanın geri açılamaması en kötü sonuçtur.
  Yedek modunda orijinal dosya, şifreli kopya doğrulanmadan asla silinmez; yazmalar
  atomiktir (geçici dosya + rename).
- **Özel katmanın güvenliği düşürmesi.** Özel katman bağımsız anahtarla en dışta
  çalışır; kırılsa bile içteki standart katmanlar sağlam kalır.
- Çekirdek kripto yapı taşlarını (AES, ChaCha20, Argon2) kendimiz yazmak. Bunlar Go'nun
  standart / `golang.org/x/crypto` kütüphanelerinden gelir.
- Sessiz bozulma: değiştirilmiş veya kesilmiş şifreli dosya **her zaman** hata verir,
  asla yanlış veri döndürmez.

## 5. Kripto mimarisi

### 5.1 Anahtarlar

- **Ana anahtar:** 256 bit, `crypto/rand` ile üretilir.
- Ana anahtar bir **anahtar dosyasında** saklanır; dosya kullanıcının parolasıyla
  sarılır: parola → **Argon2id** (varsayılan m=256 MiB, t=4, p=4; ayarlanabilir) →
  sarma anahtarı → XChaCha20-Poly1305 ile ana anahtar şifrelenir.
- Anahtar dosyası şifreli veriden **ayrı** tutulabilir (sunucuda kalmak zorunda değil).
- Alt anahtarlar ana anahtardan **HKDF-SHA-256** ile, her dosya için rastgele 32 baytlık
  dosya kimliği kullanılarak türetilir: `k_aes`, `k_chacha`, `k_ozel`.
- Anahtar dosyası veya parola kaybolursa veri **kalıcı olarak** açılamaz; araç bunu
  `keygen` sırasında açıkça uyarır ve yedek almayı önerir.
- IP adresi anahtar kaynağı olarak **kullanılmaz** (herkese açık ve tahmin edilebilir).

### 5.2 Katmanlar (içten dışa)

1. **AES-256-GCM** — `k_aes`
2. **XChaCha20-Poly1305** — `k_chacha`
3. **Cryptr özel katmanı** — `k_ozel` (bizim tasarımımız):
   - Anahtara bağlı bayt yer değiştirme (S-box) + karıştırma turlarından oluşan
     ters çevrilebilir bir dönüşüm.
   - **Tur sayısı** dosya başına rastgele seçilir (ör. 16–4096 arası) ve tek bir yere
     yazılmaz; `k_ozel`'den türetilen konumlara bayt bayt **dağıtılır**.
   - Bu katman kimlik doğrulama sağlamaz; bütünlük içteki iki AEAD katmanından gelir.

Not (dürüstlük): Özel katman ve imza yokluğu saldırganın işini zorlaştırır ama asıl
güvenlik 1. ve 2. katmanlardan ve anahtarın gizliliğinden gelir. Araç dağıtıldığında
algoritması tersine mühendislikle çıkarılabilir; tasarım bunu varsayar.

### 5.3 Akış (streaming) ve parçalar

- Veri 64 KiB'lık parçalara bölünür (canlı modda 4 KiB bloklar).
- Her parçanın nonce'u dosya kimliği + parça numarasından türetilir; son parça ayrı
  işaretlenir. Böylece parçaların yer değiştirmesi, kesilmesi veya eklenmesi tespit edilir.
- Çok büyük dosyalar (video) bellek şişmeden işlenir.

## 6. Yedek modu

Komutlar (taslak):

```
cryptr keygen  -o anahtar.key            # ana anahtar + parola
cryptr seal    -k anahtar.key <yol>...   # dosya/klasör şifrele
cryptr open    -k anahtar.key <yol>...   # çöz
```

- Çıktı biçimi: **metin**. Şifreli baytlar, anahtara bağlı karıştırılmış ~90 karakterlik
  yazdırılabilir bir alfabeyle (harf, rakam, sembol) kodlanır.
- **Uzunluk ve dolgu** (amaç: gerçek veri boyutunu gizlemek; uzunluk tek başına
  kırmayı zorlaştırmaz):
  1. **Ayarlanabilir alt sınır:** varsayılan 2048 karakter; `--min-length N` ile
     istenen değer verilir, üst sınır yoktur. Bu bir tabandır: büyük veriler
     doğal olarak çok daha uzun çıktı üretir.
  2. **Padmé dolgusu:** her çıktı boyutu kademelere yuvarlanır; yakın boyuttaki
     dosyalar aynı uzunlukta görünür. Ek yük en fazla ~%12.
  3. **`--paranoid` (isteğe bağlı):** Padmé'nin üstüne rastgele miktarda ek dolgu;
     aynı dosya her şifrelemede farklı uzunlukta çıkar. Bedeli ek disk alanı.
  - Dolgu şifreleme katmanlarının **içinde** yer alır (saldırgan dolguyu veriden
    ayıramaz); gerçek uzunluk şifreli başlıkta saklanır.
- Dosya adları ve dizin yapısı şifreli başlığın içinde saklanır; diskteki çıktı adları
  rastgeledir.
- Orijinal dosya, şifreli kopya geri çözülüp doğrulanmadan silinmez; silme isteğe
  bağlıdır (`--remove-original`).

## 7. Canlı mod (şifreli klasör)

```
cryptr init   -k anahtar.key <sifreli_dizin>
cryptr mount  -k anahtar.key <sifreli_dizin> <baglama_noktasi>
cryptr umount <baglama_noktasi>
```

- Linux FUSE üzerinden çalışır (`github.com/hanwen/go-fuse/v2`).
- Programlar bağlama noktasında normal dosyalarla çalışır; `<sifreli_dizin>`'e yalnızca
  şifreli veri yazılır.
- Dosya içeriği 4 KiB bloklar halinde, üç katmanla şifrelenir; rastgele okuma/yazma
  desteklenir (veritabanları için şart).
- Disk biçimi **ham bayt** (metin değil): 1 GB video 2 GB'a şişmez. Blok başına sabit ek
  yük vardır (nonce'lar + etiketler).
- Dosya adları da şifrelenir (dizin başına deterministik şifreleme, ör. HMAC tabanlı
  sentetik IV + XChaCha20).
- Hedef performans kaybı: düz diske göre %10–30 arası (ilk sürüm için kabul edilebilir).

## 8. Yaklaşımlar (değerlendirilen ve seçilen)

**Algoritma seviyesi**
- A) Yalnızca kendi algoritmamız — reddedildi: kırılırsa geride koruma kalmaz, denetimden
  geçmez.
- B) Yalnızca standart katmanlar — "özgün ürün" hedefini karşılamıyor.
- **Seçilen: Özel katman + içeride AES-256 ve ChaCha20 çekirdeği.** Görünüş ve özgünlük
  bizim, koruma kanıtlanmış algoritmalardan.

**Canlı kullanım**
- **Seçilen: A) FUSE şifreli klasör** — her programla çalışır, kanıtlanmış yaklaşım
  (gocryptfs benzeri).
- B) Program bazlı eklentiler — yalnızca desteklenen programlar; "her dosya" hedefine uymuyor.
- C) Çekirdek modülü — hızlı ama bir hata sunucuyu çökertir; ilk sürüm için fazla riskli.

**Dil:** Go (Claude'un kararı) — tek statik ikili, güçlü kripto kütüphaneleri, olgun FUSE
kütüphanesi.

## 9. Doğrulama

- Gidiş-dönüş testleri (şifrele → çöz = orijinal), boş dosyadan GB boyutuna kadar.
- Değiştirme testleri: tek bit değişikliği, kesilmiş dosya, yer değiştirmiş parça → hata.
- Fuzz testleri (Go yerleşik fuzzing).
- Özel katman için: ters çevrilebilirlik testi + istatistiksel rastgelelik kontrolü.
- Canlı mod: bağlı klasörde gerçek bir MySQL/SQLite veritabanı çalıştırma testi.

## 10. Kullanıcının kararları

- Kendi şifreleme katmanımız olacak, sembol karışık uzun çıktı, tur sayısı dağıtılmış.
- İçeride en güçlü standart çekirdek (AES-256 + ChaCha20).
- Kapsam: tüm dosya türleri; yalnızca MySQL değil.
- Sunucuya kurulu kalması gerekmeyen terminal komutu.
- Hem yedek hem canlı kullanım; canlı kullanım için FUSE şifreli klasör.

## 11. Claude'un kararları (düzeltilebilir)

- Go dili; anahtar dosyası + parola (Argon2id) modeli.
- Yedek modu metin, canlı mod ham bayt biçimi.
- Parça boyutları (64 KiB / 4 KiB), tur aralığı (16–4096), Argon2id parametreleri.
- Dolgu: varsayılan alt sınır 2048 karakter + Padmé; `--paranoid` isteğe bağlı.
- Dosya adlarının şifrelenmesi.
- İlk sürüm yalnızca Linux.

## 12. Uygulayıcıya bırakılanlar

- Özel katmanın S-box üretimi ve karıştırma fonksiyonunun tam ayrıntıları
  (ters çevrilebilir, anahtara bağlı, sabit zamanlı olmak şartıyla).
- Başlık ve anahtar dosyası bayt düzeni (sabit imza içermemek şartıyla).
- CLI bayrak adları ve hata mesajları.

## 13. Ek: sürüm 2 (2026-12-05)

Kullanıcının kararları (2026-12-04 gecesi):

- **Biçim v2, v1 desteği yok.** Henüz müşteri olmadığı için eski biçimle şifrelenmiş
  yedekler ve klasörler açılmaz; anahtar dosyaları aynı kalır.
- **Hız:** özel katman 64 bitlik kelimelerle çalışır (bayt bayt yerine); parçalar ve
  bloklar tüm çekirdeklerde paralel şifrelenir. Tur aralıkları değişmedi.
- **Yoğun veritabanı:** canlı modda AES katmanı XAES-256-GCM'dir (192 bit rastgele
  nonce); AES-GCM'nin dosya başına ~2^32 yazma sınırı kalkar.
- **Yarım kalan dosya:** sağlam kısmı okunur, sonunda mutlaka G/Ç hatası verir (sessiz
  kısalma yok); değişiklikler reddedilir. `cryptr repair` (klasör bağlı değilken)
  yırtık sonu keser, önce yedek kopya alır; onaramadığını raporlar.
- **Windows:** yedek modu ve canlı mod (WinFsp, cgofuse üzerinden, cgo gerekmez).
  Gerçek Windows'ta henüz denenmedi; aynı kod Linux'ta libfuse ile test edilir.
- **Lisans:** kapalı kaynak, tüm hakları saklı (LICENSE).

§7'deki %10–30 hedefi hâlâ tutturulamıyor (canlı mod büyük yazmalarda ~160 MB/s,
diskin ~1 GB/s'ine karşı); README bunu açıkça söyler.
