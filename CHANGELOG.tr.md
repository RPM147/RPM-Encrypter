# Değişiklik Günlüğü

> [English](CHANGELOG.md) (varsayılan) · **Türkçe**

## v4.12.1

v4.12.0 ile gelen klasörle eşitleme ve tam anahtar değişimi için düzeltmeler. Klasörle eşitlemeyi kullanıyorsanız lütfen güncelleyin. Kasa Biçimi v5 değişmedi.

**Betikleri etkileyebilecek değişiklikler**

- `update --sync` komutu `--recovery-shares` ile, ama paylar için klasör verilmeden çalıştırılırsa artık stdout’a yalnızca payları yazar. Değişiklik listesi ve sonuç stderr’e gider, böylece paylar doğrudan `recovery-shares combine` komutuna aktarılabilir.

**Kasayı klasörle eşitleme**

- Windows’ta, dışladığınız bir dosya artık klasörde yoksa ve bir klasör adının yalnızca büyük/küçük harfi değiştiyse dosya kasadan silinebiliyordu. Silme, onayladığınız değişiklik listesinde görünüyordu. Dışlanan dosyalar artık her durumda kasada kalır.
- Windows’ta özel harf içeren birkaç ad aynı ad sayılıyordu, örneğin `k` ile Kelvin işareti `K`. Eşitleme bu yüzden dışlanan bir dosyayı kasadan silebiliyor veya klasörü reddedebiliyordu.
- Siz değişiklik listesini okurken bir dosyanın içeriği aynı boyutta kalarak değişirse kasa artık olduğu gibi kalır.

**Uygulamada kurtarma kelimeleri**

- **Anahtar değiştir** ekranında **İçeriği de yeniden şifrele** açıkken, yeni 24 kelime gösterilmeden önce seçtiğiniz dosyalar denetlenir. Eşitleme, Stealth kasa için yeni bir dosya gerektiğini değişiklikleri göstermeden önce söyler.
- Yeni kelimeler gösterildikten sonra güncelleme veya tam anahtar değişimi başarısız olursa ya da iptal edilirse, ileti bu kelimelerin geçersiz olduğunu söyler.

**Diğer düzeltmeler**

- `rekey --full` yalnızca boş klasör içeren kasalarda da çalışır.
- Uygulama, kasanın içeriği 64 GiB’ı aştığında eski sürümlerin onu açamayacağını artık her zaman söyler.
- Kötü niyetle hazırlanmış bir kasa, güncellemeyi 16 TiB’a kadar boş veriyle oyalayabiliyordu. Sınır artık şifre çözmedekiyle aynı.

**Linux’ta bilinen sorun**

- Uygulama penceresinin kullandığı `zbus` kütüphanesinde bilinen bir zayıflık var (RUSTSEC-2026-0724). Aynı kullanıcının çalıştırdığı başka bir program, pencerenin dosya seçme penceresi ve ekran okuyucuyla bağlantısını kesebilir. Duyuruya göre veri okuyamaz veya değiştiremez. Diğer kütüphanelerle uyumlu, düzeltilmiş bir sürüm henüz yok. Komut satırı ve Windows etkilenmez.

## v4.12.0

Bir kasa artık bir klasörle eşit tutulabilir ve parola sızarsa içeriği, önce diske çözülmeden yeniden şifrelenebilir. Kasalar 64 GiB’tan fazla içerik de alabilir. Kasa Biçimi v5 değişmedi, eski kasalar açılmaya devam eder.

**Betikleri etkileyebilecek değişiklikler**

- İçeriği 64 GiB’ı aşan bir kasayı 4.12.0’dan önceki sürümler açamaz. Program böyle bir kasa oluştururken bunu söyler. Daha küçük kasalar eski sürümlerde önceki gibi açılır.
- `update` komutunun JSON çıktısına `written` alanı eklendi.

**Kasayı klasörle eşitleme**

- `update --sync <klasör>` ve **Kasa → İncele** ekranındaki **Klasörle eşitle**, kasadaki bir klasörü bilgisayarınızdaki klasörle aynı yapar. Yeni dosyalar eklenir, değişenler yenilenir, artık olmayanlar kasadan silinir.
- Kasa yazılmadan önce bütün değişiklikleri görür ve onaylarsınız. `--dry-run` yalnızca gösterir, `--yes` betiklerde soruyu atlar.
- Dışlanan dosyalar, bağlantılar ve klasörün dışındaki her şey kasada kalır. Boş veya bulunamayan klasör reddedilir, bu yüzden takılı olmayan bir disk yedeği boşaltamaz.
- Hiçbir şey değişmediyse kasa yazılmaz ve 24 kelimesi aynı kalır.

**Anahtarı tamamen değiştirme**

- `rekey --full` ve **Kasa → Anahtar değiştir** ekranındaki **İçeriği de yeniden şifrele**, bütün dosyaları yeni bir anahtarla yeniden şifreler ve yeni 24 kelime verir. Diske şifresiz hiçbir şey yazılmaz. Parola veya kelimeler sızdıysa bunu kullanın.
- Reed-Solomon kasalarda ve yeni bir dosyaya yazarak Stealth kasalarda da çalışır. Bu kasaların anahtarı önceden değiştirilemiyordu. Sabit boyutlu ve gizli kasaları yine çözüp yeniden şifrelemek gerekir.
- Kasanın daha önce aldığınız kopyaları eski parolayla açılmaya devam eder, bu yüzden onları silin.

**Büyük kasalar**

- Bir kasanın içeriği 64 GiB yerine 16 TiB’a kadar çıkabilir. Sabit boyutlu kasanın sınırı 64 GiB olarak kaldı.
- 64 GiB’ın üzerinde, kasa kendi dosya listesinde yazandan fazla veri içeriyorsa çıkarma durur.

**Güvenlik**

- Kütüphanelerdeki bilinen güvenlik açıkları artık yalnızca kod değişince değil, her hafta aranır.
- Kütüphaneler uyumlu en son sürümlerine güncellendi.

## v4.11.0

Uygulamanın arayüzü yenilendi ve çok daha az yazı içeriyor: dosyaları bırakın, parolayı yazın, tek düğmeye basın. Önceki özelliklerin hepsi duruyor. Kasa Biçimi v5 ve komut satırı değişmedi.

**Yeni görünüm**

- Uygulama bir kasa kadranıyla açılır. Kadran, pencereye sürüklediğiniz dosyalara ne olacağını söyler, işin ilerlemesini gösterir ve sonunda kilidini kapatır veya açar.
- Soldaki şeritte üç bölüm var: **Şifrele**, **Kasa** ve **Araçlar**. **Çöz**, **İncele** ve **Anahtar değiştir** artık **Kasa** bölümünde.
- Uzun açıklamalar seçeneğin yanındaki **?** simgesine taşındı. Az kullanılan seçenekler gerekene kadar kapalı durur.
- Mesajlar altta bir kartta görünür ve kendiliğinden kaybolur. Hatalar ve sonuçlar siz kapatana kadar kalır. Kuyruk ve önceki mesajlar yeni **Etkinlik** panelinde.
- Koyu ve açık tema yenilendi. Simge düğmelerinin ekran okuyucular için adı var.

**Şifrele ve Kasa**

- **Şifrele** ekranında dosyalar, parola ve ana düğme bulunur. Diğer bütün ayarlar **Seçenekler** bölümünde. Profiller sağ üstteki menüde.
- **İncele** önce kasanın dosyalarını gösterir. Dosya ekleyip silmek, yazdığınız kasayı ve parolayı kullanır.
- Dosya önizlemesi pencerenin ortasında açılır.

**Araçlar**

- Kurtarma payları, kasa karşılaştırma, klasör denetimi ve bölme/birleştirme **İncele**’den **Araçlar**’a taşındı.
- Parola üretici, bir seçeneği değiştirdiğinizde yeni parola üretir. Kendi parolanızı yazıp gücünü de görebilirsiniz. Yazdığınız parola değiştirilmez.
- Raporlar tek menüden HTML, CSV veya JSON olarak kaydedilir.

**Ayarlar**

- Değişiklikler hemen kaydedilir. Kaydet düğmesi kalktı.
- Tema artık **Ayarlar**’dan seçilir. Dil düğmesi soldaki şeritte kaldı.
- Argon2id ölçümünün önerdiği değerler **Uygula** düğmesine basınca kaydedilir.

**Klavye**

- `Esc`, açık bir menüyü veya **Etkinlik** panelini çalışan işi durdurmadan kapatır.

## v4.10.4

Bu sürüm, parçalı kasa kurtarmadaki bir veri kaybını, bazı sistemlerde oluşturulamayan, değiştirilemeyen veya çıkarılamayan kasaları ve uygulamada bir sorunu gizleyen sonuçları düzeltir. Kasa Biçimi v5 değişmedi, eski kasalar açılmaya devam eder.

**Betikleri etkileyebilecek değişiklikler**

- `split-recover`, bütün yeni parçalar yerindeyse parçalı kasanın yeni sürümünü korur. Kasa o zaman yarım kalan komuttaki parolayla açılır. Önceden her durumda önceki sürüme dönüyordu. Çıktı hangi sürümün kaldığını söyler ve hiçbir parça silinmez.
- `encrypt`, yalnızca bağlantı seçilirse hata verir. Önceden boş bir kasa oluşturuyordu.
- Sistemin oluşturamadığı bir dosya adı, şifreleme başlamadan yoluyla birlikte reddedilir.
- `--password-stdin`, ilk parolanın başındaki görünmez bayt sırası işaretini (BOM) yok sayar. Windows PowerShell bu işareti ekleyebilir. Parolası işaretle birlikte belirlenmiş kasalar aynı betikle açılmaya devam eder ve bir not `rekey` önerir.

**Parçalı kasalar**

- `split-recover` ve **Parçaları kurtar**, tamamlanmış yeni bir parçalı kasayı artık silmez. Bilgisayar, son parça yazıldıktan sonra ve günlük silinmeden önceki kısa anda kapanırsa bu olabiliyordu.

**Kasa oluşturma, değiştirme ve çıkarma**

- Windows 11’de `aux.c` veya `con.txt` gibi adlar içeren kasalar yeniden çıkarılabilir. Program artık hangi adlara izin verildiğini Windows’a sorar.
- `update`, kasada zaten bulunan adlar yüzünden kasayı artık reddetmez. Kurallar yalnızca eklediğiniz dosyalar için geçerlidir.
- Linux’ta `update`, `rekey` ve `repair` NFS sürücülerinde çalışır. Ağ sürücüsündeki parçalı kasayı kurtarmak yaklaşık üç saniye daha uzun sürer, çünkü geri yüklenen parçaların yerinde kaldığı denetlenir.
- Linux’ta sabit bağlantı desteklemeyen ağ sürücülerinde kasa oluşturulabilir.
- Bir kaynak okunamazsa hata dosyanın adını söyler. İşlem sırasında kasa değişirse hata, parçanın adını ve farkı söyler.

**Uygulama**

- Şifreleme sonucu, bağlantılar gibi kaç girdinin atlandığını gösterir.
- Şifreleme sürerken eklediğiniz dosyalar listede kalır.
- Kurtarma kartlarında kasanın gerçek adı yazar. Aynı adda bir kasa varsa veya kuyrukta bekliyorsa da bu geçerlidir.
- **Çöz** ve **İncele** artık ilk kasanın klasörünü kendiliğinden doldurmaz. Çıktı klasörü boşsa her kasa kendi klasörüne çıkarılır.
- Ayar dosyası okunamazsa uygulama bunu söyler ve o oturumda dosyaya yazmaz. Önceden kayıtlı profillerinizin yerine varsayılanlar yazılabiliyordu.
- Kasayı klasörle karşılaştırma, komut satırındaki gibi `.rpmignore` kurallarına uyar. Yeni bir kutucuk bunu kapatır.

**Güvenlik**

- Büyük bir `decrypt` sırasında konsol penceresini kapatmak artık çözülmüş dosyaları diskte bırakmaz. Windows programı yaklaşık beş saniye sonra sonlandırır ve dosyaların silinmeden önce üzerine yazılması daha uzun sürebiliyordu. Bu durumda dosyalar artık hemen silinir.
- Uygulamadaki **Anahtar Değiştir**, **Ayarlar**’daki değerler daha zayıfsa kasanın Argon2id değerlerini artık düşürmez.
- Yayımlanan programlar derleme önbelleği olmadan derlenir ve üçüncü taraf derleme adımlarının hepsi kesin bir sürüme sabitlenmiştir.

## v4.10.3

Bu sürüm, önceden fark edilmeyen sorunları görünür yapar: durdurulan programdan kalan dosyalar, açılamayan uygulama penceresi ve yetersiz disk alanı. Kasa Biçimi v5 değişmedi, eski kasalar açılmaya devam eder.

**Betikleri etkileyebilecek değişiklikler**

- `audit` artık durdurulan programdan kalan `.rpm_tmp_*` dosyalarını bildirir. Dosya açık kurtarma kelimeleri veya anahtar içerebilecekse `LeftoverPlaintext` olarak listelenir ve komut 1 koduyla çıkar. Yarım kalmış şifreli kopyalar ve parça listeleri `LeftoverEncrypted` olarak listelenir ve çıkış kodunu değiştirmez. `audit` bu dosyaları hiçbir zaman silmez. JSON çıktısına `leftover_encrypted_count` alanı eklendi.

**Disk alanı**

- `encrypt`, `decrypt`, `update`, `rekey`, `repair`, `split` ve `join`, hedef diskte yer yetmeyebilecekse yazmaya başlamadan önce uyarır. Uygulama uyarıyı iş sürerken durum çubuğunda gösterir, isterseniz işi iptal edebilirsiniz. İşlem engellenmez, çünkü bazı diskler veriyi sıkıştırır veya boş alanı yanlış bildirir.

**Uygulama**

- Windows’ta uygulama penceresi açılamazsa veya uygulama beklenmedik bir hatayla kapanırsa artık bir mesaj kutusu nedenini açıklar. Önceden uygulama mesaj vermeden kayboluyordu.

## v4.10.2

Bu sürüm, çıkarılabilir disklerde ve ağ sürücülerinde parçalı kasa kurtarmayı ve uygulamadaki bir görüntü hatasını düzeltir. Kasa Biçimi v5 değişmedi, eski kasalar açılmaya devam eder.

**Parçalı kasalar**

- `split-recover` ve **Parçaları kurtar** artık FAT32, exFAT ve ağ sürücülerinde, ayrıca disk çıkarılıp yeniden takıldıktan sonra da çalışır. Bu sürücüler adı değişen dosyaya yeni bir kimlik verebildiği için önceden “Parçalı kasa değişti” hatası alınıyordu. Yarım kalan `update`, `rekey` veya `repair` sonrasında kasa açılmıyordu. Ağ sürücüsünde kurtarma birkaç saniye uzun sürebilir, çünkü sürücü eski dosya adlarını gösterdiği sürece yeniden dener. Bu düzeltme, v4.10.1 ve öncesinin böyle bir sürücüde zaten yarım bıraktığı işlemler için geçerli değildir.
- Yarım kalan temizlikten artan yedek parçalar, o kasadaki sonraki `update`, `rekey` ve `repair` işlemlerini engellemez. Sonraki işlem bunları siler. Önceki parolayla hâlâ açılabildikleri için `audit` bunları bildirir.
- Adı tarihle biten `a.vault.20241231` gibi kasa kopyaları yeniden açılır. Önceden eksik parça sanılıyor, aynı klasördeki aynı adlı parçalı kasayı da engelliyordu.

**Uygulama ve çözme**

- Bir iş bitince durum çubuğu artık büyüyüp bütün pencereyi kaplamaz.
- Kasadaki bir dosyanın değiştirme tarihi geçersizse çözme işlemi durmaz.
- Linux’ta ağ sürücüsü bir dosyanın yazılamadığını ancak en sonda bildirirse çözme işlemi artık hata verir. Önceden bu yok sayılıyordu.
- Yerinde yapılan `repair` başarısız olunca, orada geçerli olmayan `--force` önerilmez.

## v4.10.1

Bu sürüm veri kaybı, kurtarma ve gizlilik sorunlarını giderir. Kasa Biçimi v5 değişmedi, eski kasalar açılmaya devam eder.

**Betikleri etkileyebilecek değişiklikler**

- `join` ve `repair -o` var olan bir çıktı dosyasının üzerine yazmaz. Üzerine yazmak için `--force` ekleyin.
- Anahtar dosyası kullanan bir kasada `update --recovery` için `--new-keyfile <YOL>` veya `--clear-keyfile` gerekir. Önceden anahtar dosyası sessizce kaldırılıyordu.
- `encrypt --wipe` ve `update --wipe` bir kaynak dosyayı silemezse 1 koduyla çıkar. Ctrl+C ile durdurulan komut 130 koduyla çıkar.
- Windows’ta `--exclude` içindeki ters eğik çizgi klasörleri ayırır. `.rpmignore` dosyalarındaki kaçış kuralları değişmedi.
- `cat`, `decrypt --only` ve `update --remove` adları baştaki ve sondaki boşluklar dahil aynen kullanır.
- `audit`, kalmış çözülmüş klasörleri bulgu olarak listeler. JSON çıktısına `leftover_count` alanı eklendi.

**Kasa güvenliği**

- Güvenli silmeyi iptal etmek artık yarısı bozulmuş dosya bırakmaz. O anki dosya bitirilip silinir, sonrakilere dokunulmaz.
- Aynı kasadaki iki işlem birbirinin değişikliklerini ezemez. İkincisi durur. İşlem sırasında değişen kasanın üzerine yazılmaz.
- Parçalı kasa güncellendikten sonra kilitli kalan bir yedek parça, yeni kurtarma kelimelerinin gösterilmesini engellemez.
- `encrypt`, kurtarma kelimelerini `--wipe` başlamadan önce yazar. `update --json` bu kelimeleri stdout’a yazmaz.
- Yarım kalan parçalı kasa güncellemesi, yeni `split-recover` komutuyla veya denetim sonucundaki **Parçaları kurtar** düğmesiyle geri alınabilir.
- `update`, `rekey` ve `repair` kasanın dosya izinlerini korur. Sembolik bağlantı verilirse bağlantıyı değil gerçek kasayı değiştirir.

**Gizlilik**

- Ctrl+C’ye basmak, konsol penceresini veya uygulamayı kapatmak önce çalışan işi durdurur ve çözülmüş geçici dosyaları siler. İkinci Ctrl+C veya kapatma hemen çıkar.
- Sabit bağlantı (hard link) yüzünden aynı dosya hem dış hem gizli bölmeye girecekse gizli kasa oluşturulmaz. Aksi hâlde dosya dış parolayla açılabilirdi.
- Windows’ta özel dosyalar baştan yalnızca size açık oluşturulur. Oturum temizlenince bütün parola alanları yeniden gizlenir.

**Uygulama ve denetimler**

- Son anda iptale bassanız bile uygulama, tamamlanmış işi tamamlandı olarak bildirir.
- Hiçbir şeyle eşleşmeyen dışlama desenleri için uyarı gösterilir.
- Bütünlük kontrolü, hiçbir zaman açılamayacak bozuk anahtar yuvalarını bildirir.
- **Klasörde Göster**, adında virgül olan dosyalarda da çalışır. Pano yalnızca gerçekten temizlendiyse temizlendi denir.
- Kuyruk, başka bir işin henüz şifreleyeceği klasörü silecek işi kabul etmez.
- Linux’ta adında ters eğik çizgi olan dosyalar, açık bir iletiyle baştan reddedilir.

## v4.10.0

- **Diskte Sıfır Düz Metinle Kasa Güncelleme (`update` — Akışlı Yeniden Paketleme, `rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Diske tek bayt düz metin yazmadan mevcut kasalara dosya/klasör ekleyen, güncelleyen (`--replace`) veya kaldıran (`--remove` exact/önek/glob) saf Rust `#![forbid(unsafe_code)]` iki-borulu akış motoru (`repack.rs`) eklendi (`INV-02`/`INV-03`). AEAD nonce tekrarını kesinlikle önlemek için her güncellemede taze DEK, `vault_id`, KDF tuzu ve `payload_ctx` üretir; GNU uzun yollarını (`>100 B`), PAX boyutlarını (`>8 GiB`) ve tüm geçerli v5 parça boyutlarını (`16 KiB..=16 MiB`) korur; dolgulu/gizli kasaları (`INV-06`) ve yerinde Stealth güncellemeyi (`INV-05`; `-o <yeni_dosya>` ile desteklenir) reddeder; tekil ve büyüyen/küçülen parçalı kasalarda (`.rpm_split_journal_*.json`) çökme korumalı atomik yerinde değişim sunar; kurtarma slotunu asla sessizce düşürmez (varsayılan taze 24 kelime veya kaynak kasaya karşı doğrulanan `--keep-recovery` / `--keep-recovery-stdin`) ve isteğe bağlı `--wipe` öncesi commit sonrası AEAD geri-okuma doğrulaması yapar. CLI `update` ve GUI **İncele → Kasayı Güncelle** (Kasa Gezgini **Seçileni Güncellemeye Aktar** kısayolu, güncelleme öncesi kurtarma onay penceresi ve pahalı KDF onayıyla) üzerinden kullanılabilir.
- **`.rpmignore` / Glob Hariç Tutma Filtreleri, `--only` Globları ve Doğrulanmış RAM `cat` (`rpm-storage`, `rpm-cli`, `rpm-gui`):** `*`, `?`, `**`, karakter sınıfları, `/kök`, `dizin/`, `!tersine-dahil`, Windows UTF-8 BOM temizliği, kaçışlı sondaki boşluk, boyut/kural sınırı (`256 KiB` / `4096`), symlink/üst-dizin engeli, Pass 1↔Pass 2 dondurulmuş kural anlık görüntüsü ve hazır `DEV_OS_EXCLUDE_PRESET` (`target/`, `node_modules/`, `.git/`, `.DS_Store`, `Thumbs.db` vb.) destekli saf Rust `#![forbid(unsafe_code)]`, ReDoS-dayanıklı lineer filtre motoru (`filter.rs`) eklendi. CLI `encrypt` ve yerel klasör `diff` (`--exclude`, `--exclude-dev-junk`, `--no-rpmignore`), `decrypt --only` glob desenleri (`*.pdf`, `docs/**`), GUI **Şifrele** profilleri ve ön-kontrol tahmincisi (yalıtılmış dışlanan klasör sayımı) ile GUI tek-kasa **Çöz** `--only` filtresine bağlandı. Ayrıca son AEAD bloğu ve EOF doğrulanmadan `stdout`’a tek bayt yazmayan, sabit `<= 1 MiB` sıfırlanan bloklarla (`VerifiedEntryStream`) çalışan doğrulanmış RAM `cat` (`rpm-encrypter-cli cat`) komutu eklendi (`INV-02`).
- **Cihaz KDF Kalibrasyonu, Kriptografik Keyfile & BIP-39 Diceware Üreticileri, 24-Kelime Kurtarma Kartında QR ve Rapor Dışa Aktarımı (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Gerçek Argon2id ölçümüyle cihaz KDF kalibrasyonu (`autotune_kdf_params`, CLI `bench-kdf`, GUI **Ayarlar → Bu bilgisayar için KDF ayarı** + `512 MiB` seçeneği), 2048 kelimelik BIP-39 listesiyle sıfır sapmalı Diceware parolaları (`generate_diceware_passphrase`, CLI `password --diceware`, GUI **Parola Üretici**), atomik ve özel izinli (`0o600` / Windows kullanıcıya özel DACL) CSPRNG keyfile üretimi (`keyfile.rs`, CLI `keyfile`, GUI **Parola Üretici → Anahtar Dosyası Üretici**), standart 24-kelime HTML kurtarma kartlarında çevrimdışı Alphanumeric `<svg>` QR (`recovery_sheet.rs`, `BufWriter` kopyasız, A4 ve US Letter tek sayfa baskı düzeni) ve GUI **İncele** içinde `Audit` / `Diff` sonuçları için JSON / formül-enjeksiyonu korumalı CSV / CSP-kilitli HTML dışa aktarımı (`report_export.rs`) eklendi. Kasa Biçimi v5 ve sıfır yeni dış bağımlılık korundu.

## v4.9.0

- **Shamir's Secret Sharing (`M-of-N` Kurtarma Payları), Çevrimdışı SVG QR Kartları ve Doğrudan Çoklu Payla Açma (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Mevcut 32 baytlık `Auth::RecoveryKey` entropisi üzerinde, Vault Format v5’te tek bayt değiştirmeden (`INV-01`) ve yeni harici crate eklemeden (`INV-07`) çalışan saf Rust `#![forbid(unsafe_code)]` sabit-zamanlı GF(256) (`0x11b`) Shamir bölme/birleştirme (`2 <= M <= N <= 255`) eklendi. Paylar `RPM-S1-...` (45 bayt → 72 RFC-4648 Base32 karakteri, 40-bit SHA-256 sağlama toplamı, 32-bit `set_id`, fazla paylarda polinom tutarlılık denetimi ve saf bilgi-teorik `M-1` gizliliği) biçiminde kodlanır. Saf Rust ISO/IEC 18004 QR üreteci (`qr.rs`) ile CSP uyumlu çevrimdışı `<svg>` QR kodları gömülü TR/EN yazdırılabilir A4 HTML pay kartları (`recovery_sheet.rs`, Türkçe `'İ'` normalleştirmesi dahil `INV-06` yasaklı terim korumalı) eklendi. CLI `recovery-shares split` / `combine`, doğrudan `encrypt --recovery-shares <M/N>` (çakışma koruması ve `--wipe` acil kurtarma fallback’i), `decrypt`/`inspect`/`diff` ve tüm 5 GUI kurtarma akışında doğrudan çoklu-pay desteği (`parse_recovery_secret`), Şifrele onay penceresinden pay kartı kaydı ve **İncele → Shamir Kurtarma Payları** aracı (1600 bayt ön-ayrılmış kurtarma tamponları ve tam oturum sıfırlamasıyla) eklendi.
- **Soğuk Depolama Sağlık Tarayıcısı (`audit`) ve Güvenli RS Otomatik Onarım (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Tekil ve parçalı `.vault` / `.vault.NNN` kasaları (ve `--all-files` ile yeniden adlandırılmış Stealth kasalar) için akış tabanlı, sembolik bağlantı korumalı özyinelemeli sağlık tarayıcısı (`audit.rs`, `#![forbid(unsafe_code)]`) eklendi. Hem tam hem eksik/yetim parçalı setleri tekilleştirir, yarım kalmış `.rpm_split_journal_*.json` kurtarma günlüklerini (`InterruptedSplitJournal`) tespit eder, Stealth/tanınmayan dosyaları doğrulanmış kasa yerine `OpaqueOrStealth` olarak sınıflandırır, Windows reparse etiketlerini denetleyerek OneDrive bulut klasörlerini bozmadan junction/symlink’leri engeller, varsayılan olarak salt-okunur çalışır ve açık istekte yalnızca `DegradedRepairable` Reed-Solomon kasalarını atomik olarak yerinde onarıp yeniden doğrular (`--auto-repair` / GUI **Bozuk RS Kasalarını Onar**). CLI `audit` (tamponlu sıfırlanan `--json`, `--threads`, çıkış kodu `0`/`1`) ve GUI **İncele → Soğuk Depolama Sağlık Tarayıcısı** üzerinden kullanılabilir.
- **Kasa ↔ Yerel Klasör Karşılaştırma ve `--ignore-mtime` (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** `diff` komutu ve GUI **İncele → Kasa Karşılaştırma**, kilidi açılan bir kasa başlığını diskteki canlı bir klasörle her iki yönde (`diff arsiv.vault ./klasor` veya `diff ./klasor arsiv.vault`) karşılaştıracak şekilde genişletildi; deterministik kök-önek örtüşme hizalaması (`align_vault_and_folder_manifests` — yeniden adlandırılmış klasörler, üst dizinler, toplu kasalar ve `app/app/main.rs` gibi eş-adlı iç içe klasörler dahil), parola/KDF isteminden önce gerçek dizin doğrulaması, `stderr`’de sınırlı symlink atlama bildirimi ve `--ignore-mtime` / GUI **Değişiklik zamanını (mtime) yoksay** desteği (`diff_metadata_with_options`) eklendi. Kasa Biçimi v5 değişmedi.

## v4.8.2

- **Reed-Solomon ve AEAD Çekirdek Hızlandırması (`rpm-core`):** Skaler 256 baytlık tablo tabanlı Reed-Solomon döngüleri, taşınabilir 64-bit bitsliced GF(256) kodlama ve tek geçişli sendrom hesaplaması (`#![forbid(unsafe_code)]`), 8×8 önbellek-döşemeli transpozisyon, hatasız blok erken çıkışı, slab yeniden kullanımı, birleştirilmiş okumalar ve parolasız bütünlük kontrolü/onarım sırasında gereksiz de-interleaving atlaması ile yenilendi; Vault Format v5 bayt uyumluluğu ve 8 MiB AEAD bellek tavanı korunarak RS şifrelemede yaklaşık `~2,1×`, onarımda `~1,6×` ve çözmede `~1,3×` hız artışı sağlandı. Hizalı AEAD ön-okuma (4 MiB chunk’larda 2 işçili paralellik korunarak), akış başına sıfırlanan HKDF çerçeve maskesi türetimi, azaltılmış `Condvar` uyandırmaları, `256 KiB` `OsRng` dolgu tamponu, RS dışı dolgulu kasalarda O(1) seekable boyut kontrolü, yerinde üst veri şifrelemesi ve sıralı dilim tabanlı `diff_metadata` eklendi.
- **Sıfır Tahsisatlı Boru Hattı, Paketleme/Çıkarma ve Silici I/O (`rpm-storage`):** Her blokta bellek ayıran kanal yerine sabit boyutlu, sıfırlanan halka tampon (`pipe.rs`) getirildi; tamponlu tar/gzip akışı (`256 KiB` yeniden kullanılan dosya okuma, `64 KiB` yazma/boşaltma tamponları, `flate2::bufread::GzDecoder`), sınırlı (`<= 4096`) dizin oluşturma önbelleği, `O(N * derinlik)` üst-dizin seçici çıkarma, paylaşılan `Arc<VaultMetadata>`, UTF-8 dizinlerde gecikmeli çakışma taraması, sürüm takipli `OutputExclusion` negatif önbelleği, Windows `long_fs_path` O(1) hızlı yolu, `SplitVolumeReader` aktif parça hızlı yolu + `seek_relative` ve `SecureWiper` içinde geçiş başına `OsRng` ile tohumlanan `StdRng` + yeniden kullanılan `1 MiB` üzerine yazma / `256 KiB` özet tamponları (`sync_all`, sabit bağlantı ve ACL korumaları korunarak) eklendi.
- **GUI Kasa Gezgini Sanallaştırması, Boşta Verimlilik ve CLI Tamponlama (`rpm-gui`, `rpm-cli`):** Manifest filtre/sıralama/kategori bilgileri önceden hesaplandı; filtrelenmiş satırlar, klasör ağacı, seçim sayıları ve toplam boyutlar `ExplorerCache` içinde önbelleklendi (manifest sıfırlama ve oturum temizliğinde tamamen silinir); Düz/Ağaç gezgini ile Şifrele/Çöz listeleri kararlı `push_id` ve sabit satır yüksekliğiyle `ScrollArea::show_rows` üzerinden sanallaştırıldı; RAM Önizlemede `Zeroizing` hex sayfaları ve metin `LayoutJob` önbelleklendi; 1 sn boşta ve sekme dışı 500 ms yenileme yoklaması yerine tam zaman aşımı planlamasına geçildi; CLI/GUI ilerleme EWMA hesabı zaman aralığı sonrasına alındı ve CLI `diff` / `inspect --json` çıktıları tamponlu akışa geçirildi. Kasa Biçimi v5 değişmedi.

## v4.8.1

- **Kasa oluşturma ve kurtarma.** Uygulama, şifreli üst veri sınırı aşıldığında kasayı kaydetmeden işlemi durdurur. Eşzamanlı yazıcıların yeni kasaların ve başka işlemlere ait parçaların üzerine yazması önlendi. Parçalı kasa kurtarma işlemi günlükteki yolları doğrular. Geri alma başarısız olursa yedekler ve günlük korunur.
- **Anahtar dosyaları ve parolalar.** Kaynakları silmeden önce dış ve gizli anahtar dosyaları yeniden doğrulanır. Parola değiştirirken kasa ve parçaları yeni anahtar dosyası olarak seçilemez. CLI, eski zayıf Argon2id ayarlarını en az üretim sınırına yükseltir. GUI’de yüksek KDF maliyetine verilen onay yalnızca gösterilen kasa başlığı için geçerlidir.
- **Dosya çıkarma ve masaüstü.** Geçici dosyalara erişim kısıtlandı. Çıkarma ve RAM önizleme sırasında TAR uzantıları için okuma sınırı eklendi. Explorer entegrasyonu kaldırıldığında diğer uygulamaların kayıtları korunur ve varsa önceki varsayılan geri yüklenir.
- **CLI ve yayın.** Terminalde ilerleme gösteriminin işlemi kilitlemesine yol açan hata düzeltildi. Sürüm testleri ve derlemeleri kilitli bağımlılıklarla çalışır. Kasa Biçimi v5 değişmedi.

## v4.8.0

- **Çift Lisans (`MIT OR Apache-2.0`):** Proje lisansı GPL-3.0-only yerine izin verici `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`) çift lisansına geçirildi; çalışma alanı manifestleri, sürüm paketleme ve belgeler güncellendi.
- **Silme Öncesi AEAD Doğrulaması, Kurtarma Dosyası Üzerine Yazma Engeli ve Güvenli Unwind (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Release profili `panic = "unwind"` ve RAII geçici/staging temizleyicileriyle güncellenerek worker panic korumalarının ve zeroize `Drop` bloklarının üretimde gerçekten çalışması sağlandı; geri dönüşsüz `--wipe` / `secure_wipe` öncesinde Argon2id'yi tekrar çalıştırmadan diskten tam AEAD/RS/gizli bölme geri-okuma doğrulaması zorunlu kılındı; `--recovery-out`, `--recovery-sheet` ve `recovery-sheet -o` hedeflerinde varsayılan üzerine yazma engeli (`atomic_write_private_new`, `--force` ile aşılabilir), şifreleme öncesi hedef doğrulaması, yazım hatasında 24 kelimelik ifadeyi terminale basıp silmeyi iptal etme ve GUI HTML kurtarma sayfasında kaynak/silme hedefi koruması eklendi; Explorer sağ tık kurulumunda `rpm-encrypter.exe` eksikse CLI'ye düşmek yerine açık hata verilmesi sağlandı.
- **KDF DoS Tavanı, Stealth KDF Zorunluluğu, Güvenli Tar Çıkarma, Pano ve Kuyruk Bütünlüğü (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Onaysız başlıklar için varsayılan KDF tavanı (`1 GiB / 16 iter / 16 lane`, `CryptoError::ExpensiveKdf`), CLI `--allow-expensive-kdf` ve GUI onay diyaloğu (dolgulu kasada 2× maliyet uyarısıyla) eklendi; public Stealth şifreleme API'lerinde sabit `STEALTH_KDF_PARAMS` zorunlu kılındı; tar çıkarımında `create_new(true)`, Windows rezerve aygıt adı/geçersiz karakter/sondaki nokta-boşluk reddi, klasör içi non-UTF-8 `to_string_lossy` çakışma reddi, başarısız/iptal edilen decrypt staging dizinlerinin best-effort wipe edilmesi ve yeni açılan tüm ara dizinlerin temizlenmesi sağlandı; CLI atlanan symlink/özel dosya uyarıları `stderr` + `--strict` ile raporlandı; `eframe::App::logic()` ve `on_exit()`, SHA-256 doğrulamalı pano temizleme ve Windows pano geçmiş/bulut/izleyici dışlama bayrakları (`arboard`) eklendi; kuyruğa eklenen anahtar dosyaları ekleme anında özetlendi ve ekleme/sıralamada çapraz iş `secure_wipe` çakışmaları engellendi.
- **Silme/ACL/Journal Sertleştirmesi, OWASP Şifreleme KDF Tabanı, Zayıf Parola Politikası ve Bağımlılık Güncellemeleri (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Parçalı kasalarda orijinal parça adını koruyan yedekleme ve atomik `.rpm_split_journal_<hex>.json` kurtarması (`recover_split_journal()`) eklendi; Windows silicide 128-bit `FileIdInfo`, yazılabilir handle'larda `FILE_SHARE_DELETE` kaldırılması ve açık handle üzerinden silme (`SetFileInformationByHandle`) uygulandı; paketleme sırasında dosya büyümesi ve Pass 1 ↔ Pass 2 sapması yakalandı, normal dosya `mtime` geri yüklendi; `rename_noreplace` yeniden deneme, Unix üst dizin `fsync`, Windows özel kurtarma dosyalarında kullanıcıya özel korumalı DACL ve bozuk `config.json` yedekleme + GUI açılış uyarısı eklendi; şifreleme Argon2id tabanı OWASP `19 MiB / 2 iter / 1 lane` düzeyine çıkarıldı (çözmede `8 MiB / 1 / 1` uyumluluğu korundu) ve zayıf parolalarda (`zxcvbn < 2`) açık onay istendi (CLI `--allow-weak-password`, GUI onay kutusu); `rekey` DEK/kurtarma kalıcılığı uyarıları, parolasız kontrol metinleri, `zxcvbn` önbelleği, Explorer `MultiSelectModel = "Single"`, parola bellek/undoer hijyeni ve `VaultHeader::payload_context() -> Result` eklendi; kurtarma kartı gizli-terim testi deterministik hale getirildi ve `serde_json` RustSec açıkları (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) ile yanked `serde`/`pin-project-lite` paketleri güncellendi.

## v4.7.9

- **Paketleme ve Silmede Hata Anında Durdurma (`rpm-storage`):** `collect_recursive` ve `append_recursive` (`packager.rs`) içindeki sessiz `.filter_map(Result::ok)` atlamaları ortak `sorted_children` yardımcısıyla değiştirilerek yineleme ortasında oluşan herhangi bir `read_dir` hatasında eksik kasa yayımlanmadan işlemin durdurulması sağlandı; `SecureWiper::wipe_packed_plan` (`wiper.rs`) içinde dizin temizliği sırasında oluşan okuma hatalarında `remove_dir` atlanacak, hatalar tutarlı kaydedilecek ve `DirectoryNotEmpty` dalında iptal denetlenecek şekilde hizalandı.
- **Test Paketi ve Kombinasyonel Test Betiği Sertleştirmesi (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`, `scripts`):** GUI silme iptal testleri eski test-özel `wipe_sources` kopyası yerine gerçek üretim yolu `wipe_packed_plan_for_gui` üzerine taşındı; sınırlı boru bellek testindeki sabit bekleme ve aritmetik toplam yerine deterministik kanal senkronizasyonu ve bayt bayt doğrulama getirildi; `diff_metadata` simetri/farklılık denetimi, CLI konteyner taşma ilerleme testi ve konuma bağlı `PatternReader` doğrulaması güçlendirildi; `scripts/run-combinatorial-tests.ps1` içindeki `-FullWorkspace -Release` profil uyumsuzluğu ve özet tablo çıktısı düzeltildi.

## v4.7.8

- Paketleme sırasında bir kaynak dosya arşiv başlığındaki boyuta ulaşmadan biterse şifreleme durur. Yarım kasa kaldırılır ve kaynak silme adımı atlanır. Denetim sıkıştırılmış ve sıkıştırılmamış arşivlerde uygulanır.

## v4.7.7

- **Önce Salt-Okunur İncelemeli Silme Doğrulaması ve Eşzamanlı Yazıcı Sınıflandırması (`rpm-storage`, `rpm-cli`, `rpm-gui`):** `SecureWiper` (`wipe_file_detailed`, `wipe_packed_plan`) yazma erişimi istemeden önce dosya kimliğini, uzunluğunu ve `nlink` sayısını okuma+yazma+silme paylaşımıyla salt-okunur inceleyecek şekilde yenilendi; böylece kilitli Windows sabit bağlantıları ile Unix `0o444` sabit bağlantılarında paylaşım/izin hatası önlendi ve paketleme ile silme arasında başka bir sürecin yaptığı aynı boyutlu canlı değişiklikler silme hatası yerine `Korundu (ContentChanged)` olarak sınıflandırıldı.
- **Kaynak Klasörü İçi Kurtarma Çakışma Koruması ve Özel Atomik Kurtarma Yazımı (`rpm-storage`, `rpm-cli`):** `check_encrypt_output_conflicts`, `--wipe` kapalıyken bile tüm kaynak ve gizli kaynak klasörleri için dizin kapsama denetimi (`path_is_within_dir`) yapacak şekilde genişletildi; kurtarma metinleri ve HTML kartları için Unix’te gizli baytlar yazılmadan önce `0o600` izinli geçici dosya oluşturan `atomic_write_private` eklendi.
- **Windows Sembolik Bağ / Reparse-Point ve Göreli Uzun Yol Sertleştirmesi (`rpm-storage`):** Paketleyici ve silicide `FILE_FLAG_OPEN_REPARSE_POINT` + reparse-etiketi doğrulaması (`open_regular_file` / `open_regular_nofollow_readonly`) ile Unix `O_NOFOLLOW` eklendi; Windows’ta `long_fs_path` işlevinin `\\?\` öneki öncesi göreli yolları mutlak yola çözmesi ve `resolve_path_best_effort` işlevinin NTFS junction noktalarını çözmesi sağlandı; `split::is_link_metadata` içindeki Windows dışı `clippy::needless_bool` uyarısı giderildi.
- **Gizli Kasa İlerleme Zamanlayıcısı ve GUI Silme Durum İyileştirmeleri (`rpm-cli`, `rpm-gui`):** Etkileşimli gizli parola/keyfile giriş süresinin aktarım hızını ve ETA’yı bozmaması için `CliProgressReporter` gizli kimlik doğrulaması sonrasına alındı; GUI’de `0` baytlı aktarımlar için `is_final` kontrolü hizalandı ve korunan kaynaklar, yalnızca sabit bağlantı atlamaları ile silme uyarılarını ayırt eden Türkçe/İngilizce silme özetleri eklendi.

## v4.7.6

- **Paketleme ve Çıkarma Yol/Sınır Eşitliği Sağlandı (`rpm-storage`, `rpm-cli`, `rpm-gui`):** `UnpackLimits::default()` (`max_path_depth = 128`, `max_file_count = 500_000`, `max_total_bytes = 64 GiB`) ve `sanitize_archive_path` denetimleri hem `collect_manifest` hem de canlı tar paketleyicisine (`append_recursive`) uygulandı; böylece geri açarken reddedilecek 129+ derinlikli bir yapı için tamamlanmış kasa yayımlanması veya kaynakların silinmesi önlendi. Geçerli 128 bileşenli ağaçların Windows’ta `LongPathsEnabled` ayarından bağımsız biçimde paketlenip çözülmesi için `\\?\` uzun yol desteği eklendi.
- **Kasa ve Kurtarma Çıktısı Çakışmaları Engellendi, `--wipe` Tüm Çıktılardan Sonraya Alındı (`rpm-storage`, `rpm-cli`):** Çıktı kasası, bölünmüş parçalar (`.001`..`.9999`), `--recovery-out`, `--recovery-sheet`, anahtar dosyaları ve doğrudan kaynak dosyalar arasında sembolik bağlantı ve platform büyük/küçük harf farkındalıklı çakışma denetimi (`check_encrypt_output_conflicts`, `check_recovery_targets_against_outputs`, `path_is_within_dir`) eklendi; `--recovery-out` atomik yazmaya (`atomic_write`, Unix’te `0o600`) geçirildi; `--wipe` yalnızca tüm kurtarma belgeleri başarıyla kaydedildikten sonra çalışacak şekilde yeniden sıralandı.
- **Anlık Görüntü Doğrulamalı Kaynak Silme ve Sabit Bağlantı (Hard Link) Koruması (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Şifreleme sonrası dizini yeniden listelemek yerine paketleme sırasında gerçekten okunan her dosyanın işletim sistemi kimliğini (Windows birim seri no + NTFS dosya dizini / Unix `dev` + `ino`), tam boyutunu ve SHA-256 özetini kaydeden `PackedWipePlan` eklendi. Paketlemeden sonra eklenen, değiştirilen veya atomik olarak yenilenen dosyalar ve bunları içeren klasörler dokunulmadan korunup CLI `stderr` ve Türkçe/İngilizce GUI günlüğünde açıkça bildirilir. `SecureWiper` üzerine yazmadan önce açık tanıtıcının sabit bağlantı sayısını (`nNumberOfLinks` / `nlink`) denetler; `nlink > 1` durumunda üzerine yazmayı atlayıp yalnızca seçilen adı kaldırır, diğer sabit bağlantının içeriğini bayt bayt korur ve kullanıcıyı bilgilendirir.
- **Sıkıştırma Açıkken İlerleme Birimleri, Sonlandırma Tavanı ve Tamamlanma ETA’sı Düzeltildi (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Şifreleme, çözme ve önizleme ilerlemesi sıkıştırılmış tar/gzip akışı yerine `VaultMetadata.original_size` ile aynı birimdeki sıkıştırılmamış dosya baytları üzerinden hesaplandı; disk yazımı atomik olarak tamamlanmadan `%100` bildirilmemesi sağlandı; tamamlanan aktarımlarda pozitif ETA gösterimi kaldırıldı ve başarısız/iptal edilen işlemlerin tamamlanmış görünmesi engellendi.
- **Belirlenimci Kabul ve Regresyon Testleri Eklendi (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Tam 128 ve 129 bileşenli yol sınırı (`--wipe` ve doğrudan `pack_sources` dahil), kasa/parça/kurtarma çakışmaları ve yazılamayan kurtarma çıktısında kaynak koruması, paketleme-silme arasında makine hızından bağımsız dosya ekleme/değiştirme testi, sabit bağlantı koruması ile tek bağlantılı dosya üzerine yazma kanıtı ve 8 MiB sıkışabilen/sıkışmayan girdi ilerleme ve hata/iptal testleri eklendi.

## v4.7.5

- **Taşmaya Dayanıklı Uyarlanabilir Form Simetrisi ve Denetim Hizalaması (`rpm-gui`):** `FormLayout` (`with_action_button`, `for_controls`), `styled_singleline_edit` ve `keyfile_row` yardımcıları eklendi; böylece tüm form grupları normal genişliklerde aynı sütunlara hizalanırken dar/ölçekli pencerelerde (`860 px @ %150`, `720 px`) etiketleri denetimlerin üstüne alarak taşma olmadan düzenli kalır. **Ayarlar** Görünüm ve Kriptografi sütunları, **Şifrele** Konteyner Boyutu / Parçalı Bölme denetimleri, **İncele** üst ve seçici çıkarma etiket sütunları, satır içi filtre/özel MiB/arama/üretilen parola kutusu yükseklikleri ve alt durum çubuğu tek düzende eşitlendi.
- **Kasa Gezgini ve Uzun Yol Yatay Taşması Düzeltildi (`rpm-gui`):** **Kasa Gezgini**’nde (hem Düz Liste hem Klasör Ağacı) uzun dosya ve klasör adları sağa sabitlenmiş boyut/sayım bilgisi ve tam yol ipucuyla kısaltıldı; tüm sekmelerdeki anahtar dosyası yolları kısaltılarak 250 karakterlik yolların `CentralPanel` alanını ekrandan taşırması önlendi.
- **Eksik Anahtar Dosyasının 24 Kelimelik Acil Kurtarmayı Engellemesi Düzeltildi (`rpm-gui`, `rpm-cli`):** GUI **Çöz**, **İncele** ve **Seçici Çıkarma** iş parçacıkları ile arayüz işleyicilerinde `use_recovery` açıkken anahtar dosyası yüklemesi atlandı; CLI `decrypt --keyfile` ve `inspect --keyfile` seçeneklerine (`diff` ile tutarlı biçimde) `conflicts_with_all = ["recovery", "recovery_stdin"]` eklendi.
- **Boşluk Parola Kilidi, Erken Kimlik Silme, Türkçe `İ`/`ı` Harf Eşleştirme ve `Ctrl+L` Ön Kontrol Sıfırlaması Düzeltildi (`rpm-gui`, `rpm-storage`):** GUI Çöz/İncele/Önizle/Çıkar/Karşılaştır parola boşluk kontrolü Şifrele/Anahtar Değiştir/CLI ile eşitlendi (parolada `.is_empty()`, kurtarma ifadesinde `.trim().is_empty()`); seçici çıkarma hedef klasörü ve Kasa Karşılaştırma doğrulaması kullanıcı parolasını sıfırlamadan önce yapılacak şekilde düzeltildi; Türkçe `İ`/`ı` ve birleştirici nokta (`U+0307`) normalleştirilmesi profil tekilleştirme (`config.rs`, `state.rs`, `encrypt.rs`), RAM önizleme `Ctrl+F` araması (`preview.rs`) ve Klasör Ağacı sıralamasına (`explorer.rs`) uygulandı; `Ctrl+L` ile önbellekteki `preflight_outer`/`preflight_hidden` verileri de temizlendi.
- **Genişletilmiş Stres ve Regresyon Test Kapsamı (`rpm-gui`, `rpm-cli`, `rpm-storage`):** Başsız düzen testindeki `CentralPanel` taşma denetimi mantıksal pencere genişliğine (`logical_w - 214 px`) bağlandı; **Ayarlar** ve **Şifrele** denetim hizası ile satır içi giriş kutusu yükseklik denetimleri, dar/ölçekli/HiDPI + 250 karakter yol + Ağaç/Düz liste + kurtarma modu stres testleri ve eksik anahtar dosyasıyla kurtarma, yalnızca boşluk içeren parola, Türkçe `İ`/`ı` profil/önizleme ile CLI `--keyfile` + `--recovery` çakışma testleri eklendi.

## v4.7.4

- **Tüm Sekmelerde Giriş Kutusu ve Düğme Simetrisi Eşitlendi (`rpm-gui`):** **İncele ve Bütünlük Denetimi**, **Seçici Dosya Çıkarma**, **Kasa Karşılaştırma (A/B)**, **Parçalı Böl / Birleştir**, **Çöz**, **Anahtar Değiştir** ve **Şifrele** (dış ve gizli bölme) formları ortak satır yardımcılarıyla (`form_label_width`, `form_field_width`, `form_row`, `form_text_edit`, `form_action_button`) hizalandı; tüm giriş kutuları aynı sol/sağ kenar, genişlik ve yüksekliğe, yanlarındaki `Gözat...` / `Göster` / `Gizle` (`Browse...` / `Show` / `Hide`) düğmeleri de eşit boyut ve dikey hizaya kavuşturuldu.
- **Dar Pencere Taşması ve Uzun Yol Kırpılması Düzeltildi (`rpm-gui`):** **Anahtar Değiştir** sekmesinde yeni keyfile satırının `860 px` Türkçe görünümde taşmasına yol açan ızgara düzeni satır sarımlı düzene geçirildi; kaynak/kasa listeleri, durum çubuğu hızlı eylem şeridi ve toplu iş kuyruğunda uzun dosya yolları tam yol ipucuyla kısaltılarak sağdaki eylem düğmelerinin görünür kalması sağlandı.
- **Türkçe/Unicode Filtreleme, Profil Tekilleştirme, Dil Yer Tutucuları, Ön Kontrol Sıfırlaması ve Arşiv Seçicileri Düzeltildi (`rpm-gui`, `rpm-storage`):** Kasa Gezgini dosya aramasında Türkçe/Unicode büyük-küçük harf duyarsızlığı (`Ö`, `Ş`, `Ç`, `Ğ`, `Ü`, `İ`, `I`/`ı`) düzeltildi; şifreleme profillerinde kaydet/sil/seç harf karşılaştırması `config.rs` yeniden yükleme davranışıyla eşitlendi; `TR`/`EN` geçişlerinde dokunulmamış **İncele** / **Kasa Karşılaştırma** varsayılan metinlerinin güncellenmesi sağlandı; `Ctrl+L` (**Oturumu Temizle**) sonrasında kalan kaynakların ön kontrol taramasının takılı kalmaması için tarama anahtarı sıfırlandı; `normalize_archive_selector` işlevindeki `/./` ve yinelenen `.` segment hatası giderildi.
- **Test Paketi Sertleştirmesi ve Başsız Piksel Simetri Denetimi (`rpm-gui`, `rpm-storage`):** Altı sekmenin tamamında, TR/EN, Koyu/Açık tema, sistem yazı tipleri, `860–1920 px` genişlikler, `%80–%150` ölçekler ve dolu/açık panel durumlarında giriş kutuları ile eylem düğmelerinin hizasını, yüksekliğini ve taşmasızlığını piksel hassasiyetinde doğrulayan başsız test eklendi; `--release` profilinde zamanlama yarışını önlemek için iptal/silme canlı testi sıkıştırılamaz veriyle sertleştirildi ve bulunan tüm uç durumlar için regresyon testleri eklendi.

## v4.7.3

- **Kenar Çubuğu Genişleme ve Arayüzün Sağa Kayma Hatası Düzeltildi (`rpm-gui`):** Sol kenar çubuğu tam `214 px` genişliğe kilitlendi (`Panel::exact_size(214.0)`) ve alt `TR/EN` + `Açık/Koyu` düğme genişlik hesabı düzeltilerek kenar çubuğunun her karede `+2 px` büyüyüp orta içerik alanını pencerenin sağına itmesi giderildi.
- **Tüm Sekmelerde Düğme Satırı ve Yatay Taşma Düzeltmeleri (`rpm-gui`):** **İncele** sekmesindeki büyük dikey boşluğa yol açan `horizontal_wrapped` içi iç içe `add_enabled_ui` blokları doğrudan `ui.add_enabled` çağrılarıyla değiştirildi; `section_card` ve `dropzone_frame` için hem `min_width` hem `max_width` sınırlandı; iki sütunlu **Şifrele** ve **Kasa Karşılaştırma** düzenlerindeki çift boşluk taşması ve Türkçe `Parola + Göster` genişlik marjları giderilerek `860 px–1920 px` aralığında tüm sekmeler sıfır yatay taşmayla hizalandı.
- **Çok Kareli Başsız (Headless) Düzen Regresyon Testi (`rpm-gui`):** Altı sekmenin tamamı, Koyu/Açık tema, TR/EN dil, açık Gizli Kasa paneli ve `860 / 1080 / 1280 / 1920 px` çözünürlüklerde her sekme için 15 kare boyunca kenar çubuğu sabitliğini ve sıfır taşmayı doğrulayan test eklendi.

## v4.7.2

- **Saf Rust Arayüz Restorasyonu — Siyah, Grafit Gri ve Kobalt Mavi Tema (`rpm-gui`):** Eski neon yeşil-turkuaz renk paleti, hiçbir yeni harici kütüphane eklenmeden ve Vault Format v5 ya da kriptografi/depolama katmanlarına dokunulmadan hem Koyu hem Açık modda tutarlı mat siyah (`#0B0D10`), grafit gri (`#161A22`) ve kobalt mavi (`#3B82F6` koyu / `#2563EB` açık) temayla yenilendi.
- **Tam Genişlikli Kartlar ve Pencere Kenarına Sabitlenen İnce Kaydırma Çubukları (`rpm-gui`):** İçerik alanının ortasında süzülen beyaz kaydırma çubuğu ve sağdaki ölü boşluk kaldırıldı (`ScrollArea::auto_shrink([false, false])`); tüm sekme kartları tam genişlikte sağ kenara hizalandı ve ince kayan kaydırma çubukları pencere kenarına sabitlendi.
- **İki Sütunlu Duyarlı Şifreleme Ekranı ve Yenilenen Bileşenler (`rpm-gui`):** **Şifrele** sekmesi geniş ekranlarda (`>= 780 px`) iki sütunlu düzene geçirilerek **Şimdi Şifrele** ve **Kuyruğa Ekle** düğmelerinin kaydırmadan görünür kalması sağlandı; sol mavi aktif göstergeli sade kenar çubuğu (`214 px`), 4 dilimli özel parola gücü çubuğu, tüm altı sekmede (`Şifrele`, `Çöz`, `İncele`, `Anahtar Değiştir`, `Parola Üretici`, `Ayarlar`) hizalı `egui::Grid` formları, yan yana Kasa Karşılaştırma A/B panelleri ve boştayken gizlenen ince durum ilerleme çubuğu eklendi.
- **Depo ve Belge Adlandırması (`RPM147/RPM-Encrypter`):** Depo bağlantıları, sürüm kontrol listeleri ve WinGet paket betikleri `RPM147/File-Encrypter` yerine `RPM147/RPM-Encrypter` adresine güncellendi.

## v4.7.1

*(Yayımlanmayan `v4.7.0` etiketinin yerine geçen ilk yayımlanmış `4.7.x` GitHub sürümüdür; hem Çok Çekirdekli Paralel AEAD + Reed-Solomon Boru Hattı ve Çevrimdışı Yazdırılabilir Kurtarma Kartı özelliklerini hem de aşağıdaki eşzamanlılık, bellek ve iptal sertleştirmelerini içerir.)*

- **GUI Oturum Çerçeveleme, Panik Kilidi (`Ctrl+L`) ve İptal Sertleştirmesi (`rpm-gui`):** Her GUI arka plan işçisi `WorkerScope { epoch, job_id }`, iş-başına iptal belirteci ve `catch_unwind` kurtarma ile kapsandı; `Ctrl+L` / **Oturumu Temizle** artık aktif işçileri iptal eder, `session_epoch` değerini artırır, aktif kuyruk takibini temizler ve eski uçuş hâlindeki güncellemeleri düşürürken işletim sistemi panosuna dokunmamayı sürdürür; işlem sürerken 24 kelimelik kurtarma modalından çift eşzamanlı şifreleme başlatılması engellendi; `İptal`/`Esc` ile bekleyen/aktif kuyruklar duraklatılır ve normal iptalde kırmızı hata afişleri/günlükleri bastırılır; tek karelik `Ctrl+L`/`Ctrl+1..6` kısayol algılaması düzeltildi.
- **Sınırlı Boru Bellek Tavanı ve Uçtan Uca İptal (`rpm-storage`, `rpm-core`):** Çözme/önizlemedeki `10×` yığın bellek amplifikasyonunu ortadan kaldırmak için `PipeWriter::write` iletileri `64 KiB` (`PIPE_MAX_CHUNK_BYTES`) ile sınırlandı (`1 MiB–16 MiB` parçalarda boru belleği `<= 640 KiB`); `check_integrity`, `inspect`, `diff`, `wipe_sources`, RAM önizleme okumaları, `RsSeekableReader::load_window` ve `unlock_seekable` sonrası / `skip_exact` / `rs.finish()` yollarına iptal desteği bağlanarak iptallerde tutarlı `Cancelled` dönüşü ve geçici dizin temizliği sağlandı.
- **Paralel AEAD/RS ve Bellek Kilidi Sertleştirmesi (`rpm-core`):** İç içe AEAD+RS iş parçacığı bütçe paylaştırması (`split_nested_threads`), dengeli RS dilim bölünmesi (`threads = 17..=64`), 2 parçalı akışlarda tembel işçi sınırlaması, açık `ScopedJoinHandle::join` koruması (`JoinWorkersGuard`), `RsEncoderWriter` üzerinde yapışkan `poisoned` koruması, `RsWorkerPool` dispatch öncesi yardımcı panik kontrolleri, `Scan` üzerinde yapışkan `io_failed` koruması eklendi ve `mem.rs` içinde `unlock_key_page` OS sayfa kilidi TOCTOU yarışı (`unlock_memory` boyunca sayfa kilidi mutex'i tutularak) kapatıldı.
- **CI/Release Güvenilirliği:** Ubuntu GitHub Actions iş akışlarında kullanılmayan üçüncü taraf `packages.microsoft.com` apt kaynakları kaldırıldı ve `Acquire::Retries=3` etkinleştirildi.

## v4.7.0

- **Çok Çekirdekli Sınırlı Bellekli Paralel AEAD ve Reed-Solomon Boru Hattı (`rpm-core`, `rpm-storage`, CLI, GUI):** Vault Format v5’te hiçbir değişiklik (`INV-01`) ve yeni harici bağımlılık olmadan, `#![forbid(unsafe_code)]` altında `8 MiB` sabit tampon bütçeli kayan pencereli paralel AES-256-GCM parça boru hattı (`pipeline.rs`) ve talep üzerine ölçeklenen paralel `RS(255, 239)` dilim kodlayıcı/okuyucu/tarayıcı (`rs.rs`) eklendi. Doğrulanmamış düz metin bırakmayan sıralı parça çıkışı (`INV-02`), deterministik `Zeroizing` bellek temizliği (`INV-07`), tek parça veya `--threads 1` akışlarda sıfır iş parçacığı maliyeti, kısmi işçi hatası/panik koruması ve gerçek OS `io::Error` kodu korunumu sağlanır. CLI’da `encrypt`, `decrypt`, `inspect`, `repair` ve `diff` komutlarına `--threads <0..=64>`, GUI **Ayarlar** sekmesine ise kalıcı **AEAD / Reed-Solomon İş Parçacığı** seçicisi (`pipeline_threads`, `0` = otomatik) eklendi.
- **Çevrimdışı Yazdırılabilir Kurtarma Kartı (`.html`) (`rpm-storage`, CLI, GUI):** Katı CSP (`default-src 'none'; style-src 'unsafe-inline';`), sıfır JavaScript, sıfır harici URL/yazı tipi, önceden BIP-39 doğrulaması, tam HTML kaçışı, `Zeroizing<String>` tamponu, atomik yazım (Unix’te `0o600`) ve gizli bölme bilgisini ya da `keyfile_hash` değerini asla içermeyen `INV-06` makul inkâr korumasıyla kendi kendine yeten A4/Letter baskı uyumlu HTML kurtarma kartı (`recovery_sheet.rs`) eklendi. CLI’da `encrypt --recovery-sheet <YOL> [--recovery-sheet-lang <en|tr>]` (`--wipe` çakışma korumalı) ve bağımsız `recovery-sheet -o <YOL> [--vault-name <AD>] [--has-keyfile] [--lang <en|tr>] [--recovery-stdin]` alt komutu ile GUI 24 kelimelik onay penceresinde **Yazdırılabilir Kart Kaydet (.html)...** düğmesi olarak entegre edildi.

## v4.6.0

- **Parçalı Kasa Bölme / Birleştirme ve Sıfır Geçici Dosyalı Sanal Okuyucu (`rpm-storage`, CLI, GUI):** Vault Format v5’te hiçbir değişiklik ve yeni harici bağımlılık olmadan akış tabanlı çok parçalı kasa bölme (`.vault.001`, `.vault.002`, ...) eklendi. CLI’da `encrypt --split-mb <MiB>`, bağımsız `split --part-mb <MiB>` ve `join` alt komutları; GUI’de **Parçalı Bölme** hazır seçenekleri (`25 / 100 / 500 / 2000 / 4000 MiB (FAT32 Güvenli)` ve özel MiB), kayıtlı **Şifreleme Profili** kalıcılığı (`split_part_mib`), ön kontrol parça sayısı tahmini, sürükle-bırak `.001/.002` tekilleştirmesi ve **İncele** altında açılır **Parçalı Kasa Böl / Birleştir** aracı desteklenir. `decrypt`, seçici çıkarma, RAM önizleme, `inspect`, `diff`, `rekey` ve Reed-Solomon `repair`; aynı anda tek dosya tanıtıcısı kullanan sanal `Read + Seek` okuyucu (`SplitVolumeReader`) ile diske geçici birleştirilmiş dosya yazmadan parçalı kasaları doğrudan okur.
- **Kasa Gezgini Klasör Ağacı ve Filtreler (GUI İncele):** Düz manifest listesi; üç durumlu klasör onay kutuları, özyinelemeli dosya/bayt toplamları, **Tümünü Aç / Tümünü Kapat**, sabit genişlikli rozetli dosya türü filtreleri (`Metin / Kod`, `Görsel`, `Arşiv`, `Medya / PDF`, `Diğer / İkili`) ve boyut filtreleri (`<= 16 MiB Önizlenebilir`, `< 1 MiB`, `1–16 MiB`, `> 16 MiB`) içeren etkileşimli **Klasör Ağacı / Düz Liste** gezginiyle değiştirildi.
- **Gelişmiş RAM-İçi Önizleme (Metin Arama, Görsel Yakınlaştırma/Döndürme ve Hex Görüntüleyici):** Sıfır-disk RAM önizleme penceresi; satır hizalı UTF-8 sayfalama, açılır satır numaraları, eşleşme vurgulama ve sayfalar arası gezinme sunan Unicode/Türkçe uyumlu `Ctrl+F` araması, kapatmada pikselleri temizleyen kayıpsız `90°` sağa/sola görsel döndürme ve yakınlaştırma (`%25–%400` / `%100` / `Sığdır`) ile ikili dosyalar için sayfalı `4 KiB` salt okunur Hex + ASCII görüntüleyici ile güncellendi.
- **Depolama Katmanı Sertleştirme ve Denetim Düzeltmeleri:** Çok parçalı kaydetme iki fazlı yedek/geri alma takası ile sertleştirildi (`ReadOnly` ve kilitli dosya koruması); yalnızca o anki çalıştırmaya özgü `OutputExclusion` ile Stealth dışı geçici dosyaların kaynak klasöre paketlenmesi ve Stealth modda önceden var olan `<ad>.NNN` kullanıcı dosyalarının sessizce atlanması engellendi; `join` ve `repair -o` için split seti üzerine yazma korumaları, NTFS ile uyumlu Unicode harf eşleştirme (`Ş/ş`, `Ö/ö`, `Ü/ü`, `Ç/ç`, `Ğ/ğ`), `rekey_stream` içinde tam parça çerçeve + `final_flag == 1` + EOF doğrulaması, `O(N)` split tekilleştirme, 255 bayt sınırı için kısa `.rpm_tmp_` adları ve CLI ile eş GUI `secure_wipe` / gizli bölme çakışma korumaları eklendi.

## v4.5.0

- **Pano-Güvenli Hareketsizlikte Otomatik Kilit ve Manuel Panik Temizleme (`Ctrl+L`):** **Ayarlar**’da yapılandırılabilir hareketsizlik süresi (`Kapalı`, `1`, `5`, `15`, `30` dk; varsayılan `5` dk) ve kenar çubuğunda **Oturumu Temizle (`Ctrl+L`)** eklendi; uygulama içi tüm parolaları, kurtarma cümlelerini, RAM önizlemelerini, yüklü manifestleri, Vault Diff çıktılarını, üretilen parolaları, işlem günlüklerini, işlem sonrası banner’ları ve bekleyen kuyruk bilgilerini sıfırlarken **işletim sistemi panosuna kesinlikle dokunmaz**. Aktif aktarımlar (önizleme dışı) sayacı otomatik erteler.
- **Kayıtlı Şifreleme Profilleri (Hazır Şablonlar ve Özel Profiller):** 3 hazır profil (**Günlük Yedek**, **Uzun Ömürlü Arşiv (RS)**, **Maksimum Gizlilik (Stealth)**) ve `config.json` içinde sıfır gizli bilgiyle saklanan en fazla 32 kullanıcı profili eklendi; Stealth/Reed-Solomon karşılıklı dışlaması korunur ve **Gizli Kasa** etkinken `Otomatik` konteynerler otomatik olarak `50 MiB`’a çekilir.
- **Ön Kontrol Boyut, Reed-Solomon Ek Yükü ve Konteyner Sığma Tahmincisi:** Şifreleme başlamadan önce **Şifrele** sekmesinde arka plan kaynak boyutu taraması (`packager.rs` ile uyumlu sembolik bağ atlamalı ve iptal edilebilir), kesin `RS(255, 239)` parite hesabı (`~%6,7`) ve canlı konteyner sığma göstergeleri (**Sığar**, **Sıkıştırmaya Bağlı** veya minimum MiB önerili **Sığmaz**) eklendi.
- **İşlem Sonrası Hızlı Aksiyonlar, Odak Dışı Uyarı ve Sıfırlamalı Toplu İş Kuyruğu:** Alt şeride tek tıkla **Klasörde Göster** ve **Şimdi Doğrula**, pencere odak dışındayken isteğe bağlı görev çubuğu uyarısı ve yeniden sıralama/duraklatma/devam/iptal-duraklatma ile sansürlü hata ayıklama çıktısı sunan sıralı sıfırlamalı iş kuyruğu (**Kuyruğa Ekle**) eklendi.
- **Önceden Kısıt Netliği, Güvenilirlik Sertleştirme ve Güvenlik Bakımı:** Çakışan Stealth/RS anahtarları ipucuyla pasifleştirildi; Re-Key, SSD silme, `.vault` dışı Stealth bırakma ve `16 MiB` önizleme sınırı notları eklendi; gzip CRC32 kuyruk boşaltma ve platformlar arası tar yol temizliği güçlendirildi; `url` `2.5.9`’a güncellendi (`RUSTSEC-2026-0592`); önizleme iptal/değişim kilidi, Windows yazı tipi yedeği ve Stealth tuz `RPMR` çakışma kaçınması düzeltildi; donmuş `v4.4.0` altın kasa testleri, deterministik fuzzing ve tepe-RAM/tek-geçiş I/O koruma testleri eklendi.

## v4.4.0

- **İsteğe Bağlı Reed-Solomon Bit-Rot Koruması (`RS(255, 239)`):** Standart, dolgulu ve gizli Vault Format v5 kasaları için CLI’da `--reed-solomon` ve GUI **Şifrele**’de **Reed-Solomon Bit-Rot Koruması (~%7 parite)** eklendi. 64 yollu bayt serpiştirmesi (`15.292 B` iç veri → `16.320 B` akış bloğu) ve üçlü CRC32 korumalı `RPMR` dış başlığıyla Saf Rust (`#![forbid(unsafe_code)]`, sıfır yeni bağımlılık) olarak geliştirildi; blok başına `512` ardışık bozuk bayta (bir disk sektörüne) kadar onarır.
- **Şeffaf Kurtarma ve Parolasız Atomik Onarım:** `decrypt`, seçici çıkarma, RAM-içi önizleme, `inspect`, `diff` ve bütünlük kontrolleri blokları şeffaf biçimde çözüp onarılan baytları sayar. `rpm-encrypter-cli repair` (yerinde veya `-o <YOL>`) ve GUI **İncele → Onar (Reed-Solomon)** (`repair_vault_v5`) eklendi.
- **Kriptografik Sınırlar ve UX İyileştirmeleri:** RS paritesi Stealth Modu ile kesin olarak dışlayıcıdır, kaza sonucu oluşan disk hasarını AES-256-GCM doğrulamasından *önce* onarır (geçerli parite kurcalanmış veriyi asla doğrulamaz), dış sahte bloklar onarılamayacak kadar hasarlıyken bile sağlam gizli bölme kurtarmasını korur ve yerinde `rekey` işlemini nötr `CryptoError::UnsupportedOperation` ile reddeder.

## v4.3.0

- **İsteğe Bağlı Stealth Modu (Şifreli Dış Başlık):** Dolgusuz, dolgulu ve gizli kasalarda CLI `--stealth` ve GUI **Stealth Modu (Şifreli Başlık)** eklendi. Düz metin `RPMV` imzası ve JSON başlık kaldırılarak sabit boyutlu dış parola/kurtarma slotları ve HKDF XOR maskeli parça çerçeveleri sabit OWASP Argon2id profiliyle (`64 MiB / 3 yineleme / 4 şerit`) şifrelenir.
- **Ayırt Edilemeyen Hatalar ve Yalnızca Özet Bütünlük Kontrolü:** Stealth kasalarda yanlış parola veya eksik/yanlış keyfile tekdüze biçimde `AuthenticationFailed` döner (`KeyfileRequired` sızdırmaz); `RPMV` taşımayan dosyalarda parolasız denetim yalnızca boyut ve SHA-256 (`sha256_only: true`) döndürür ve `rekey` reddedilir.
- **Stealth Depolama ve UX İyileştirmeleri:** Stealth şifreleme doğrudan yeni hedefe (`create_new`) akar ve seçili klasör içindeki çıktı yolunu otomatik dışlar; GUI dosya seçicileri tüm uzantıları kabul eder (`All Files`).

## v4.2.0

- **Yalnızca RAM İçi Sıfır-Disk Önizleme:** Standart, dolgulu ve gizli bölmelerde diske geçici dosya yazmadan `16 MiB`’a kadar dosya önizlemesi (`extract_entry_to_memory_v5` ve GUI **İncele → Önizle**) eklendi; tüm bölme AEAD doğrulaması bitmeden gösterilmez, sayfalı UTF-8 metin ve `PNG/JPEG/WebP/GIF/BMP` görselleri desteklenir ve pencere kapatma, `Esc`, sekme veya kasa değişiminde bellek sıfırlanır.
- **Nötr Re-Key Hata Raporlaması:** Sabit boyutlu konteynerlerde kullanılamayan `rekey` işlemi dolgu varlığını sızdırmayan nötr yerelleştirilmiş hata döndürür.

## v4.1.0

- **Konteyner Dolgusu:** Sabit MiB konteyner boyutları (`--container-mb` ve GUI **Konteyner Boyutu (Padding)**) gerçek arşiv boyutunu `OsRng` rastgele baytlarıyla gizler.
- **Gizli Kasa (Makul İnkâr Edilebilirlik):** Herhangi bir sabit boyutlu konteyner içine sonda yer alan 108 baytlık AES-GCM mini başlık ve maskeli çerçevelerle ikinci bir gizli bölme (`--hidden`, `--hidden-keyfile`, `--hidden-no-compress`) gömülebilir.
- **Bölme Farkındalıklı İşlemler ve Belge Temizliği:** `decrypt`, seçici çıkarma, `inspect` ve `diff` girilen kimlik bilgisine göre dış/gizli bölmeyi seçer; dolgulu kasalarda `rekey` kapatılır, `24` kelimelik kurtarma cümlesi yalnızca dış kasayı açar; iki dilli belgeler eklendi ve eski Python `legacy/` dizini Git takibinden çıkarıldı.

## v4.0.2

- **Vault Diff:** İki kasa başlığındaki doğrulanmış dosya listelerini boyut ve zaman damgasıyla karşılaştırır (`diff` komutu ve GUI **İncele**).
- Masaüstü arayüzü `eframe 0.31`’den `0.37`’ye yükseltildi ve `quick-xml 0.30.0` istisnası kaldırıldı.
- Ayarlar ekranına Argon2id yineleme/paralellik ayarları ve arayüz ölçeği (`%80–%150`) eklendi.
- Parola Üretici’ye büyük/küçük harf, rakam, sembol ve karıştırılabilir karakter filtresi eklendi.

## v4.0.1

- GUI ve CLI’da şifreleme/çözme sırasında canlı aktarım hızı ve tahmini kalan süre (ETA); CLI’da `--progress auto|always|never` bayrağı eklendi.
- Seçici çıkarmada atlanan girdiler de arşiv açma boyut sınırına sayılır.
- CI’a `cargo-deny` denetimi ve GitHub Release paketlerine imzalı build provenance doğrulaması eklendi.
- Taşınabilir Windows ZIP paketi için WinGet manifest üreteci ile bozuk/sınır girdiler için dayanıklılık testleri eklendi.

## v4.0.0

- **Saf Rust Göçü:** Masaüstü uygulaması ve CLI ortak Saf Rust çekirdeğine taşındı; Vault Format v5 bilinçli olarak v4 ile geriye dönük uyumlu değildir (eski Python/Flet uygulaması önceki Git geçmişinde arşivlenmiştir).
- **Vault Format v5:** `1 MiB` AES-256-GCM parçalarıyla akış şifreleme ve kimlik doğrulama.
- **Masaüstü Uygulaması:** Türkçe/İngilizce arayüz, sürükle-bırak ve Windows sürümünde uygulama simgesi/ürün meta verisi gömme.
- **Seçici Çıkarma ve Daha Güvenli Açma:** Tar-bomb ve yol atlama koruyuculu stage-and-swap geçici dizin doğrulaması.
- **Taşınabilir Sürümler:** Windows ZIP, Linux `.tar.gz` ve `SHA256SUMS.txt` paketleri ([paketleme betiği](scripts/package-release.ps1)).
