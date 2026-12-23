# RPM Encrypter kullanım kılavuzu

> [English](USER_GUIDE.md) (varsayılan) · **Türkçe**

RPM Encrypter, dosya ve klasörlerinizi bilgisayarınızda şifreleyip `.vault` uzantılı bir kasaya kaydeder. Bu kılavuz Vault Format v5 içindir.

## Uygulamayı açma

Windows’ta indirdiğiniz ZIP paketini bir klasöre çıkarın ve `rpm-encrypter.exe` dosyasına çift tıklayın. Pencere açılamazsa bir mesaj kutusu nedenini gösterir. Çoğu zaman ekran kartı sürücüsünü güncellemek yeterlidir, ayrıca `rpm-encrypter-cli.exe` pencere olmadan da çalışır. Linux’ta `.tar.gz` paketini çıkarın, o klasörde bir terminal açın ve `./rpm-encrypter` komutunu çalıştırın. `libxkbcommon-x11.so` yüklenemedi hatası alırsanız `libxkbcommon-x11-0` (Debian, Ubuntu) veya `libxkbcommon-x11` (Fedora, Arch) paketini kurun.

Uygulama varsayılan olarak Türkçe arayüzle açılır; sol menünün altından veya **Ayarlar** sekmesinden dili (`TR / EN`) ve temayı (**Açık / Koyu**) değiştirebilirsiniz. Windows kullanıcıları **Ayarlar** sekmesinden yönetici izni gerektirmeden (yalnızca kendi oturumu için) Explorer sağ tık **Encrypt with RPM Encrypter** menüsünü ve `.vault` çift tık açma ilişkisini ekleyip kaldırabilir.

## Dosyaları şifreleme

Şifreleme ve çözme sırasında ilerleme çubuğunun yanında aktarım hızını (ör. MiB/s) ve tahmini kalan süreyi görebilirsiniz.

1. Dosyaları veya klasörleri uygulama penceresine sürükleyin. **Şifrele** sekmesinde listeyi ve kasanın kaydedileceği yeri kontrol edin. İsterseniz **Şifreleme Profili** alanından hazır bir şablon (*Günlük Yedek*, *Uzun Ömürlü Arşiv (RS)*, *Maksimum Gizlilik (Stealth)*) seçebilir veya kendi parolasız profilinizi kaydedebilirsiniz; kaynak eklediğinizde **Ön Kontrol (Boyut ve Kapasite Tahmini)** kartından toplam boyutu, RS ek yükünü ve sabit konteyner sığma durumunu başlatmadan önce görün.
2. Uzun, benzersiz bir parola girip tekrarlayın. Ek koruma için boş olmayan bir **anahtar dosyası (keyfile)** seçebilirsiniz. Bu durumda kasayı parolayla her açtığınızda aynı içeriğe sahip dosya da gerekir. Anahtar dosyasının yedeğini kasa dışında, güvenli bir yerde saklayın.
3. **Şimdi Şifrele** düğmesine (veya arka planda başka iş sürerken **Kuyruğa Ekle** düğmesine) basın. Ekrandaki **24 kelimelik BIP-39 kurtarma cümlesini** sırasıyla kâğıda yazın — ya da tekil kart için **Yazdırılabilir Kart Kaydet (.html)...** düğmesini kullanın veya `M` / `N` (`2..=16`) seçip **Shamir Pay Kartları Kaydet (.html)...** ile kurtarma anahtarını gömülü çevrimdışı SVG QR kodlu `N` bağımsız karta bölün (herhangi `M` pay kasayı açar; `M-1` pay hiçbir bilgi vermez; `Ctrl+P` ile çevrimdışı yazdırıp ardından `.html` dosyalarını diskten silin). Kaydettiğinizi onaylayıp devam edin. Bu 24 kelimeyi (veya `M` payı) bilen biri dış kasayı parola veya anahtar dosyası olmadan açabilir. Kâğıtları kasadan ayrı ve güvenli yerlerde tutun.
4. İşlem tamamlandığında alt hızlı erişim şeridindeki **Şimdi Doğrula** veya **Klasörde Göster** düğmesini kullanın ve yeni kasayı ayrı bir klasöre çözerek dosyalarınızı açabildiğinizi kontrol edin. Bu kontrolü yapana kadar asılları saklayın.

## Konteyner Boyutu (Padding) ve Gizli Kasa (Makul İnkâr Edilebilirlik)

Gerçek içerik boyutunu gizlemek veya tek bir `.vault` dosyası içine ikinci, kriptografik olarak ayırt edilemeyen bir gizli bölme yerleştirmek için sabit boyutlu konteyner kullanabilirsiniz:

- **Konteyner Boyutu (Padding):** **Şifrele** sekmesinde `Otomatik (İçerik Boyutu)` yerine `10 MiB`, `50 MiB`, `100 MiB`, `500 MiB` veya `Özel (MiB)` (1–65536 MiB arası) bir hedef boyut seçin; ya da CLI’da `--container-mb <MiB>` bayrağını verin. İçerikten kalan boşluk `OsRng` rastgele baytlarıyla doldurulur.
- **Gizli Kasa (Makul İnkâr Edilebilirlik):** **Şifrele → Gizli Kasa (Makul İnkâr Edilebilirlik)** panelini açıp onay kutusunu işaretleyin. Gizli kaynakları, dış paroladan **farklı** bir gizli parolayı ve isterseniz ayrı bir gizli anahtar dosyasını seçin. Dış parola yalnızca sahte (decoy) kasayı, gizli parola yalnızca gizli kasayı açar; dışarıdan bakıldığında dosyanın normal dolgulu bir kasadan ayırt edilmesi mümkün değildir.
- **Stealth Modu (Şifreli Başlık):** **Şifrele** sekmesinde **Stealth Modu (Şifreli Başlık)** kutucuğunu işaretleyerek (veya CLI’da `--stealth` vererek) baştaki düz metin `RPMV` imzasını ve JSON başlığı kaldırabilirsiniz. Dosya ilk bayttan son bayta kadar rastgele gürültü gibi görünür, herhangi bir uzantıyla (`.bin`, `.dat` vb.) yeniden adlandırılabilir; her zaman sabit OWASP Argon2id profilini (`64 MiB / 3 yineleme / 4 paralellik`) kullanır ve parolasız kontrolde yalnızca dosya boyutu ile SHA-256 özetini gösterir. Sabit boyut, Gizli Kasa ve dış kasa için 24 kelimelik kurtarma cümlesi ile birlikte kullanılabilir.
- **Reed-Solomon Bit-Rot Koruması (~%7 parite):** **Şifrele** sekmesinde **Reed-Solomon Bit-Rot Koruması (~%7 parite)** kutucuğunu işaretleyerek (veya CLI’da `--reed-solomon` vererek) standart, dolgulu veya gizli v5 kasalarını disk bozulmasına karşı koruyabilirsiniz (`16.320` baytlık her blokta `512` ardışık bozuk bayta kadar otomatik düzeltme). Stealth Modu ile birlikte seçilemez (şifresiz parite sendromları dosyayı rastgele gürültüden ayırt edilebilir kılar) ve RS korumalı kasalarda `rekey` kapalıdır.
- **Önemli kısıtlar:**
  - Gizli kasa için sabit bir konteyner boyutu zorunludur (`Otomatik` kullanılamaz).
  - **24 kelimelik kurtarma cümlesi yalnızca dış (sahte) kasayı açar;** makul inkâr edilebilirlik gereği gizli kasa için kurtarma cümlesi oluşturulmaz.
  - Makul inkâr edilebilirliği korumak amacıyla sabit boyutlu (dolgulu) konteynerlerde **Anahtar Değiştir (`rekey`)** devre dışıdır.
  - **Çöz**, **İncele** ve **Kasa Karşılaştırma (Vault Diff)** girilen kimlik bilgisine göre dış veya gizli bölmeyi otomatik seçer.

```sh
# Sabit 50 MiB konteyner içine dış (sahte) + gizli kasa oluşturma
./rpm-encrypter-cli encrypt ./SahteBelgeler --container-mb 50 --hidden ./GizliDosyalar --hidden-keyfile ./gizli.key

# Etkileşimsiz betiklerde: ilk satır dış parola, ikinci satır gizli parola
printf "DisParola!\nGizliParola!\n" | ./rpm-encrypter-cli encrypt ./SahteBelgeler --container-mb 10 --hidden ./GizliDosyalar --password-stdin
```

Gizli bölmeyi çözmek veya incelemek için `decrypt`, `inspect` veya `diff` komutlarında gizli parolayı (ve bağlıysa `--keyfile ./gizli.key` seçeneğini) vermeniz yeterlidir.

## Kasayı açma

`.vault` dosyasını pencereye sürükleyin. **Çöz** sekmesinde parolayı girin ve kasaya bağladıysanız anahtar dosyasını seçin (gizli bölme açıyorsanız gizli parolayı ve varsa gizli anahtar dosyasını girin). Dış kasanın parolasını veya anahtar dosyasını kaybettiyseniz kurtarma cümlesi seçeneğini işaretleyip 24 kelimeyi aynı sırayla veya `M` adet Shamir kurtarma payını (`RPM-S1-...`, her satıra bir pay) girin. **Şimdi Çöz** düğmesine basın. Çıktı klasörü boşsa her kasa kendi klasörüne çıkarılır. Dosyaları başka yerde toplamak için bir klasör seçin. Çıkarılan dosyalar şifresizdir.

## Kasayı inceleme ve seçici dosya çıkarma

Tüm kasayı açmadan içeriği kontrol etmek veya yalnızca belirli dosyaları çıkarmak için **İncele** sekmesini kullanın:

- **Bütünlük Kontrolü (Parolasız) ve Onarım:** **Bütünlük Kontrolü (Parolasız)** düğmesi kasa başlığını, tüm veri parçalarının (chunk) çerçeve yapısını, sonda bozuk/artık bayt bulunmadığını (veya konteyner boyutunu), Reed-Solomon ile onarılabilir bayt sayısını ve dosyanın SHA-256 özetini parola girmeden doğrular. Disk hasarı almış Reed-Solomon korumalı kasalarda parolasız atomik onarım için **Onar (Reed-Solomon)** düğmesini (veya CLI’da `rpm-encrypter-cli repair <kasa> [-o <kopya>]` komutunu) kullanabilirsiniz.
- **Meta Veriyi İncele, Kasa Gezgini, RAM-İçi Önizleme ve Seçilenleri Çıkar:** Parola veya kurtarma cümlesiyle şifreli dosya listesini açtıktan sonra dosyaları **Klasör Ağacı** veya **Düz Liste** görünümünde üç durumlu klasör seçimi, tür/boyut filtreleri ve arama kutusuyla gezebilirsiniz. Herhangi bir dosyanın yanındaki **Önizle** düğmesiyle (`16 MiB` sınırına kadar) UTF-8 metinleri (satır numarası ve `Ctrl+F` aramasıyla), görselleri (`PNG/JPEG/WebP/GIF/BMP`, yakınlaştırma ve `90°` döndürmeyle) veya ikili dosyaları salt-okunur Hex + ASCII görünümünde diske tek bayt geçici dosya yazmadan yalnızca RAM içinde görüntüleyebilirsiniz (önizleme yalnızca tüm bölme AEAD doğrulamasından geçtikten sonra açılır; pencere kapatma, `Esc`, sekme veya kasa değişiminde bellek sıfırlanır). Dilerseniz onay kutularıyla seçip **Seçilenleri Çıkar** düğmesine basın. *(Arka planda seçilen bölmenin tüm şifreli parçaları yine doğrulanır.)*
- **Parçalı Kasa Bölme / Birleştirme (Split / Join):** **Şifrele** sekmesinden **Parçalı Bölme (Split)** boyutunu (`4000 MiB (FAT32 Güvenli)` veya özel MiB; profillere kaydedilebilir) seçerek ya da CLI’da `--split-mb <MiB>` vererek çıktıyı doğrudan `.vault.001`, `.vault.002`, ... parçalarına bölebilirsiniz. Mevcut bir `.vault` dosyasını bölmek veya parçaları yeniden birleştirmek için **İncele → Parçalı Kasa Böl / Birleştir** aracını (ya da CLI `split` / `join`) kullanabilirsiniz. **Çöz**, **İncele**, **Kasa Karşılaştırma**, **Anahtar Değiştir** ve **Onar** `.vault.001` açıldığında tüm parçaları diske geçici birleştirme dosyası yazmadan sanal olarak okur. Birleştirme, kaydetme penceresinde onaylamadığınız sürece var olan bir dosyanın üzerine yazmaz (CLI: `--force`).
- **Yarım Kalan Parçalı Kasayı Kurtarma:** Parçalı kasa güncellenirken, onarılırken veya parolası değiştirilirken bilgisayar kapanırsa parçalar eksik kalabilir. Klasörü **Soğuk Depolama Sağlık Tarayıcısı** ile tarayıp yarım kalan işlemin yanındaki **Parçaları kurtar** düğmesine basın (veya `rpm-encrypter-cli split-recover <herhangi bir parça>` çalıştırın). Yeni sürüm tamamlanmamışsa önceki kasa geri gelir ve önceki parolasıyla açılır. Bütün yeni parçalar yerindeyse yeni sürüm kalır ve yarım kalan komuttaki parolayla açılır. Mesaj hangisinin kaldığını söyler. İkinci durumda eski parçalar yanında `.rpm_bak_*` dosyaları olarak durur. Bunlar hâlâ önceki parolayla açılır ve kasadaki bir sonraki değişiklikte silinir.
- **Shamir Kurtarma Payları (Böl / Birleştir):** Mevcut bir 24 kelimelik kurtarma cümlesini `M-of-N` `RPM-S1-...` paylarına ve gömülü SVG QR kodlu çevrimdışı HTML kartlarına bölmek veya `M` payı tekrar 24 kelimeye birleştirmek için **İncele → Shamir Kurtarma Payları** bölümünü (ya da CLI `recovery-shares split` / `combine` komutlarını) kullanabilirsiniz.
- **Soğuk Depolama Sağlık Tarayıcısı:** `.vault` ve parçalı `.vault.NNN` kasalarını (ve yeniden adlandırılmış Stealth kasalar için isteğe bağlı **Tüm dosyaları tara** / `--all-files`) özyinelemeli tarayıp eksik parçaları, yarım kalmış bölme günlüklerini, çözülmüş dosya içerebilecek `.rpm_unpack_*` klasörlerini, kalmış `.rpm_tmp_*` dosyalarını, yapısal bozulmaları ve Reed-Solomon bit-rot hasarını görmek için **İncele → Soğuk Depolama Sağlık Tarayıcısı** bölümünü (veya CLI `audit <klasor>`) kullanın. Varsayılan olarak salt-okunurdur; **Bozuk RS Kasalarını Onar** (`--auto-repair`) yalnızca onarılabilir RS kasalarını atomik olarak yerinde onarıp kalan bozuk baytın `0` olduğunu yeniden doğrular. Kalmış bir `.rpm_tmp_*` dosyası ya yalnızca yer kaplayan yarım bir şifreli kopya veya parça listesidir ya da açık kurtarma kelimeleri veya anahtar içerebilir. Tarayıcı dosyanın türünü yazar ve dosyayı hiçbir zaman silmez. Çalışan bir işlem yoksa dosyayı siz silin. Kurtarma kelimeleri veya anahtar içerebiliyorsa Geri Dönüşüm Kutusu’nu da boşaltın.

## Kasa ve klasör karşılaştırma (Vault Diff)

**İncele → Kasa Karşılaştırma (Vault Diff)** bölümünde **Kasa A**’yı seçin ve Hedef B olarak **Kasa B** veya **Yerel Klasör** seçin. Kasa tarafları için parola + varsa anahtar dosyasını, 24 kelimelik kurtarma cümlesini veya `M` Shamir payını girin; isterseniz **Değişiklik zamanını (mtime) yoksay** kutucuğunu işaretleyip **Kasaları Karşılaştır** düğmesine basın. Yerel klasörde **.rpmignore kurallarını uygula** kutucuğu (varsayılan olarak açık), şifrelemenin dışarıda bıraktığı dosyaları karşılaştırmada da dışarıda bırakır. Yalnızca başlıklar okunur; aynı konteynerin dış ve gizli bölmeleri karşılaştırılabileceği gibi önceki bir şifreli yedek ile diskteki canlı klasör arasındaki farklar da görülebilir. Eklenen ve silinen yollar A’dan B’ye göre gösterilir. “Değişmedi” sonucu üst-verilerin (yol, boyut ve yoksayılmadıysa değişiklik zamanı) eşleştiği anlamına gelir; dosya içeriklerinin birebir aynı olduğunu kanıtlamaz.

Terminalde aynı karşılaştırmayı yapmak için aşağıdaki komutları kullanın (`--json`, `--ignore-mtime`, `--no-rpmignore`, `--keyfile-a/b`, `--recovery-a/b` desteklenir; hem `kasa -> klasor` hem `klasor -> kasa` yönünde çalışır):

```sh
./rpm-encrypter-cli diff ./onceki.vault ./sonraki.vault
./rpm-encrypter-cli diff ./onceki.vault ./yerel-klasor --ignore-mtime
```

## Ayarlar, Oturum Kilidi, İş Kuyruğu ve Parola Üretici

**Hareketsizlikte Oturum Temizleme ve Panik Kilidi (`Ctrl+L`):** Sol kenar çubuğunun altındaki **Oturumu Temizle (Ctrl+L)** düğmesine basarak (veya `Ctrl+L` kısayoluyla) uygulama içindeki tüm parola alanlarını, kurtarma cümlelerini, RAM önizlemeyi, yüklenmiş dosya listesini, karşılaştırma çıktılarını, günlüğü ve bekleyen iş kuyruğunu anında sıfırlayabilirsiniz. **Ayarlar → Hareketsizlikte Oturum Temizleme** `1–30` dakika (varsayılan `5 dakika`) işlem yapılmadığında aynı temizliği otomatik uygular; aktif aktarım sürerken sayaç ertelenir. Bu temizlik **sistem panonuzdaki içeriklere kesinlikle dokunmaz**.

**Toplu İş Kuyruğu ve Hızlı Aksiyonlar:** **Şifrele** / **Çöz** sekmelerindeki **Kuyruğa Ekle** veya **İncele** sekmesindeki **+ Kuyruk** düğmeleriyle işleri sıralayıp duraklatabilir veya sırasını değiştirebilirsiniz. İşlem tamamlanınca alt şeritte **Klasörde Göster** ve uygun işlemlerde **Şimdi Doğrula** düğmeleri görünür; pencere odak dışındaysa görev çubuğu uyarısı tetiklenir (ayarlardan kapatılabilir).

**Ayarlar** sekmesinde Argon2id bellek (`19–256 MiB`, OWASP asgari `19 MiB`), yineleme sayısı (`2–10`), paroladan anahtar türetirken yapılan iş miktarını; paralellik (`1–16`) ise bu işin kaç şeride bölüneceğini ayarlar. **AEAD / Reed-Solomon İş Parçacığı** seçicisiyle sınırlı bellekli çok çekirdekli boru hattı için `Otomatik`, `1` (tek iş parçacığı) veya `2–64` çalışan seçebilirsiniz. Arayüzü büyütmek veya küçültmek için %80–150 arasındaki hazır ölçeklerden birini seçin. Tercihlerin sonraki açılışta da kullanılması için **Tercihleri Kaydet** düğmesine basın.

**Parola Üretici** sekmesinde büyük harf, küçük harf, rakam ve sembol sınıflarından en az birini seçin. Parolayı elle yazacaksanız karıştırılabilir karakterleri hariç tutarak `0`, `O`, `1`, `l` ve `I` karakterlerini elemeniz mümkün.

## Parolayı değiştirme

**Anahtar Değiştir** sekmesinde kasayı seçin. Mevcut parolayı, varsa bağlı anahtar dosyasını ve yeni parolayı girin. Yeni parolayı doğrulayıp **Anahtarı Güncelle** düğmesine basın.

Bu işlem yalnızca standart (dolgusuz) kasalarda kasa anahtarını yeni parolayla yeniden şifreler. Bu adımın maliyeti kasa boyutundan bağımsızdır (O(1)). Uygulama değişikliği kaydederken şifreli içeriği kopyalar. Büyük kasalarda işlem süresi uzayabilir ve diskte yaklaşık bir kasa boyutu kadar boş yer gerekir. Yeni parola **Ayarlar**’daki Argon2id değerlerini kullanır. Kasanın kendi bellek veya yineleme değeri daha yüksekse kasa kendi değerlerini korur ve bu günlüğe yazılır. *(Sabit boyutlu veya gizli kasa içeren konteynerler güvenlik gerekçesiyle `rekey` işlemini reddeder.)*

> **Güvenlik notu:** `rekey` mevcut Veri Şifreleme Anahtarını (DEK) ve 24 kelimelik kurtarma slotunu **değiştirmez**. Eski parola ile birlikte eski bir kasa kopyasını ele geçirmiş veya 24 kelimelik kurtarma cümlesini bilen biri yenilenmiş kasayı hâlâ çözebilir. Kimlik bilgisi sızıntısı durumunda **kasayı çözüp yeni bir kasa olarak yeniden şifreleyin**.

## Komut satırından hızlı kullanım

Örnekte paket klasöründe bir terminal açıldığı, `Belgeler` klasörünün ve `anahtar.key` dosyasının burada bulunduğu varsayılır. Windows PowerShell’de komutların başındaki `./rpm-encrypter-cli` yerine `.\rpm-encrypter-cli.exe` yazın. Parolayı program sorduğunda girin. `encrypt` komutunun gösterdiği kurtarma cümlesini güvenli bir yere kaydedin. `--wipe` kullanırsanız cümle, kaynak dosyalar silinmeden önce gösterilir.

```sh
# Klasörü parola + anahtar dosyasıyla şifrele ve çevrimdışı yazdırılabilir HTML kurtarma kartı üret
./rpm-encrypter-cli encrypt ./Belgeler --keyfile ./anahtar.key --recovery-sheet ./Belgeler-kurtarma.html --recovery-sheet-lang tr

# Mevcut 24 kelimelik kurtarma cümlesinden çevrimdışı yazdırılabilir HTML kart üret
./rpm-encrypter-cli recovery-sheet -o ./Belgeler-kurtarma.html --vault-name Belgeler.vault --has-keyfile --lang tr

# Şifreleme sırasında doğrudan 2/3 Shamir SVG QR HTML pay kartları üret
./rpm-encrypter-cli encrypt ./Belgeler --recovery-shares 2/3 --recovery-shares-sheets-dir ./paylar --recovery-sheet-lang tr

# Mevcut 24 kelimeyi 2/3 Shamir paylarına böl veya M payı geri birleştir
./rpm-encrypter-cli recovery-shares split --threshold 2 --shares 3 --sheet-dir ./paylar --lang tr
./rpm-encrypter-cli recovery-shares combine

# Soğuk depolama klasörünü denetle (varsayılan salt-okunur; bozuk RS onarımı için --auto-repair ekle)
./rpm-encrypter-cli audit ./SogukArsiv --threads 4
./rpm-encrypter-cli audit ./SogukArsiv --auto-repair --json --threads 4

# Sabit 25 MiB konteyner olarak şifrele
./rpm-encrypter-cli encrypt ./Belgeler --container-mb 25

# Şifreli başlıkla (Stealth Modu) sabit 25 MiB konteyner oluştur
./rpm-encrypter-cli encrypt ./Belgeler --stealth --container-mb 25

# Reed-Solomon bit-rot koruması (~%7 parite) ile 4 iş parçacığı kullanarak şifrele
./rpm-encrypter-cli encrypt ./Belgeler --reed-solomon --threads 4

# FAT32 uyumlu 4000 MiB parçalar hâlinde şifrele (.vault.001, .002, ...)
./rpm-encrypter-cli encrypt ./Belgeler --split-mb 4000

# Mevcut kasayı böl veya parçaları tek .vault dosyasında birleştir
./rpm-encrypter-cli split ./Belgeler.vault --part-mb 100
./rpm-encrypter-cli join ./Belgeler.vault.001 -o ./Belgeler.birlesik.vault   # var olan dosyanın üzerine yazmak için --force ekle

# Güncelleme, onarım veya rekey yarım kaldıysa parçalı kasayı kurtar
./rpm-encrypter-cli split-recover ./Belgeler.vault.001

# Hasarlı Reed-Solomon kasasını parolasız atomik olarak onar (yerinde veya kopyaya)
./rpm-encrypter-cli repair ./Belgeler.vault --threads 4
./rpm-encrypter-cli repair ./Belgeler.vault -o ./Belgeler.onarildi.vault

# Dış + gizli bölme oluştur (sıkıştırmasız gizli bölme + gizli keyfile)
./rpm-encrypter-cli encrypt ./Sahte --container-mb 50 --hidden ./Gizli --hidden-keyfile ./gizli.key --hidden-no-compress

# Oluşan kasayı aç (--threads 0..=64 desteklenir; 0 = otomatik, 1 = tek iş parçacığı)
./rpm-encrypter-cli decrypt ./Belgeler.vault --keyfile ./anahtar.key --threads 4

# Kurtarma cümlesiyle aç (yalnızca dış bölme için geçerlidir)
./rpm-encrypter-cli decrypt ./Belgeler.vault --recovery

# Yalnızca tek dosya, alt klasör veya glob deseni seçerek aç (--only tekrarlanabilir)
./rpm-encrypter-cli decrypt ./Belgeler.vault --only Belgeler/notlar.txt --only "*.pdf"

# Doğrulanmış tek bir dosyayı diske yazmadan RAM üzerinden stdout'a akıt (varsayılan 16 MiB sınırı)
./rpm-encrypter-cli cat ./Belgeler.vault Belgeler/notlar.txt

# Geliştirici/sistem çöplerini ve özel globları dışlayarak şifrele (.rpmignore otomatik uygulanır; kapatmak için --no-rpmignore)
./rpm-encrypter-cli encrypt ./Proje --exclude-dev-junk --exclude "*.log"

# Dolgusuz kasayı diske düz metin yazmadan yerinde güncelle (dosya ekle, değiştir, glob ile kaldır)
./rpm-encrypter-cli update ./Belgeler.vault --add ./2026-fatura.pdf --remove "eski/*.tmp" --threads 4

# Kurtarma cümlesiyle güncelle ve yeni parola belirle (anahtar dosyalı kasada son iki seçenekten biri gerekir)
./rpm-encrypter-cli update ./Belgeler.vault --add ./2026-fatura.pdf --recovery --new-keyfile ./yeni.key   # veya --clear-keyfile

# Bu bilgisayar için Argon2id KDF kalibrasyonu yap, kriptografik keyfile veya Diceware parolası üret
./rpm-encrypter-cli bench-kdf --target-ms 1000
./rpm-encrypter-cli keyfile -o ./anahtar.key --bytes 4096
./rpm-encrypter-cli password --diceware --words 6

# Parola istemeden yapısal bütünlük + SHA-256 kontrolü (RS kasalarda --threads desteklenir)
./rpm-encrypter-cli inspect ./Belgeler.vault --integrity-only --threads 4

# Aynı anahtar dosyasını kullanarak parolayı değiştir (dolgusuz kasalarda)
./rpm-encrypter-cli rekey ./Belgeler.vault --keyfile ./anahtar.key
```

`encrypt`, `decrypt`, `inspect`, `repair` ve `diff` komutlarında `--threads <0..=64>` seçeneği sınırlı bellekli paralel AEAD ve Reed-Solomon boru hattı iş parçacığı sayısını belirler (`0` = otomatik çekirdek tespiti, `1` = tek iş parçacığı). `encrypt` ve `decrypt` komutlarında `--progress` seçeneği, hız ve tahmini kalan süre bilgilerinin standart hata akışına (`stderr`) ne zaman yazılacağını belirler. `auto` varsayılandır ve yalnızca etkileşimli terminalde gösterir. `always` çıktı yönlendirilse de gösterir. `never` ilerleme bilgisini kapatır.

```sh
./rpm-encrypter-cli decrypt ./Belgeler.vault --keyfile ./anahtar.key --progress always
```

Windows’ta `--exclude` hem `alt/dosya.txt` hem `alt\dosya.txt` yazımını kabul eder. `.rpmignore` dosyalarında klasörleri yalnızca `/` ayırır, `\` ise sonraki karakteri kaçışlar. Hiçbir şeyle eşleşmeyen dışlama için uyarı gösterilir.

**Boru ile parola verme:** `--password-stdin` her parola için bir satır okur. Windows PowerShell, gönderilen metnin başına görünmez bir bayt sırası işareti (BOM) koyabilir. Program bunu yok sayar. 4.10.4’ten önceki sürümler işareti yeni parolanın parçası yapıyordu. Böyle bir kasa aynı betikle açılmaya devam eder ve bir not, parolayı `rekey` ile yeniden belirlemenizi önerir.

**Bağlantılar ve dosya adları:** Klasördeki bağlantılar uyarıyla atlanır. Yalnızca bağlantı seçerseniz şifreleme başlamaz, gerçek klasörü seçin. Sisteminizin oluşturamadığı bir ad, örneğin Windows’ta `nul`, şifreleme başlamadan reddedilir. Linux’ta oluşturulan bir kasada `a:b.txt` gibi Windows’un oluşturamadığı adlar bulunabilir. Böyle bir dosyayı `cat` ile okuyun veya kasayı Linux’ta çıkarın.

**Boş alan:** Hedef diskte yer yetmeyebilecekse program yazmaya başlamadan önce uyarır, sonra devam eder. Kasayı yerinde değiştirmek yeni kopyanın tamamı kadar boş yer ister, çünkü yeni kasa bitene kadar eskisi silinmez. Disk dolarsa komut hata verir, eski kasa ve dosyalarınız olduğu gibi kalır.

**Komutu durdurma:** Durdurmak için Ctrl+C’ye bir kez basın. Komut geçici dosyalarını siler ve `130` koduyla çıkar. İkinci kez basarsanız hemen çıkar, bu durumda çözülmüş dosyalar içeren bir `.rpm_unpack_*` klasörü kalabilir. Yarım kalan çözülmüş dosyaların silinmeden önce üzerine yazılır. Konsol penceresini kapatırsanız dosyalar yalnızca silinir, çünkü Windows birkaç saniye tanır. `--wipe` sırasında durdurursanız o an üzerine yazılan dosya yine silinir, kalan kaynak dosyalar sağlam kalır. Çıkış kodları: `0` başarılı, `1` hata (silinemeyen kaynak dosya dahil), `2` yanlış kimlik bilgisi veya komut kullanımı, `130` Ctrl+C ile durdurma.

## Windows için WinGet manifesti oluşturma

Windows ZIP paketini ve `SHA256SUMS.txt` dosyasını `dist/` klasörüne koyun. Proje kökünde PowerShell ile aşağıdaki komutları çalıştırın. Betik, manifestleri `dist/winget/RPM147.RPMEncrypter/4.10.4/` klasörüne yazar.

```powershell
.\packaging\winget\generate-manifests.ps1 -Version 4.10.4
winget validate --manifest .\dist\winget\RPM147.RPMEncrypter\4.10.4
```

WinGet’e gönderim adımları için paketleme belgesine bakın. [WinGet paketleme belgesi](../packaging/winget/README.tr.md)

## SSD ve güvenli silme

SSD ve USB belleklerde **güvenli silme** seçeneği eski verilerin fiziksel olarak silinmesini garanti edemez. Yedekler ve eşitlenen klasörler de şifresiz kopyalar içerebilir. Hassas dosyalarla çalışıyorsanız en baştan tam disk şifrelemesi kullanın. [Güvenlik ayrıntıları](../SECURITY.tr.md)
