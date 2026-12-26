# RPM Encrypter kullanım kılavuzu

> [English](USER_GUIDE.md) (varsayılan) · **Türkçe**

RPM Encrypter dosya ve klasörlerinizi bilgisayarınızda şifreler ve `.vault` uzantılı bir kasaya koyar. Bu kılavuz Vault Format v5 içindir.

## Uygulamayı açma

**Windows:** İndirdiğiniz ZIP paketini bir klasöre çıkarın ve `rpm-encrypter.exe` dosyasına çift tıklayın. Pencere açılamazsa bir mesaj kutusu nedenini gösterir. Çoğu zaman ekran kartı sürücüsünü güncellemek yeter. `rpm-encrypter-cli.exe` pencere olmadan da çalışır.

**Linux:** `.tar.gz` paketini çıkarın, o klasörde bir terminal açın ve `./rpm-encrypter` komutunu çalıştırın. `libxkbcommon-x11.so` yüklenemedi hatası alırsanız `libxkbcommon-x11-0` (Debian, Ubuntu) veya `libxkbcommon-x11` (Fedora, Arch) paketini kurun.

Uygulama Türkçe açılır. Dili sol alttaki **EN / TR** düğmesiyle değiştirebilirsiniz.

## Pencere

Soldaki şeritte üç bölüm vardır:

- **Şifrele:** Yeni kasa oluşturur.
- **Kasa:** Var olan bir kasayla çalışır. Üstteki seçicide **Çöz**, **İncele** ve **Anahtar değiştir** bulunur.
- **Araçlar:** Parola ve anahtar dosyası üretir, kurtarma paylarını, karşılaştırmayı, klasör denetimini ve kasa bölmeyi içerir.

Şeridin altında **Etkinlik**, **Oturumu temizle**, dil ve **Ayarlar** düğmeleri durur. Dosyaları pencereye bırakabilirsiniz. Ekrandaki yazı, bıraktığınızda ne olacağını söyler. Bir seçeneğin yanındaki **?** simgesi o seçeneği açıklar.

| Kısayol | Ne yapar |
|---|---|
| `Ctrl+1` … `Ctrl+6` | Şifrele, Çöz, İncele, Anahtar değiştir, Araçlar, Ayarlar |
| `Ctrl+L` | Oturumu temizler |
| `Esc` | Açık pencereyi kapatır, açık pencere yoksa çalışan işi durdurur |

## Dosyaları şifreleme

1. Dosya veya klasörleri **Şifrele** ekranına bırakın.
2. Uzun ve başka yerde kullanmadığınız bir parola yazıp tekrarlayın.
3. **Şifrele** düğmesine basın.
4. Uygulama **24 kelimelik kurtarma cümlesini** gösterir. Kelimeleri sırasıyla kâğıda yazın veya **Yazdırılabilir kart...** ile kaydedip yazdırın. Kaydettiğinizi işaretleyin ve **Şifrelemeyi başlat** düğmesine basın.
5. Kasa hazır olunca **Doğrula** düğmesine basın. Asıl dosyaları silmeden önce kasayı ayrı bir klasöre çözüp dosyalarınızı açabildiğinizi görün.

Bu 24 kelimeyi bilen herkes kasayı parolasız ve anahtar dosyasız açabilir. Kâğıdı kasadan ayrı ve güvenli bir yerde tutun. Kartı HTML olarak kaydettiyseniz yazdırdıktan sonra dosyayı silin.

Kelimeleri tek kâğıda yazmak yerine kişilere dağıtabilirsiniz: aynı pencerede **Paylara böl (Shamir)** bölümünü açın. Örneğin 3 paydan herhangi 2’si kasayı açar, tek pay hiçbir bilgi vermez.

### Seçenekler

Formun altındaki **Seçenekler** bölümünde bulunurlar. Bölüm kapalıyken açık olan seçenekler başlığın yanında yazar.

| Seçenek | Ne yapar | Bilmeniz gereken |
|---|---|---|
| Kayıt yeri | Kasanın kaydedileceği klasör | Boşsa ilk dosyanın yanına kaydedilir. |
| Anahtar dosyası | Parolaya ek ikinci anahtar | Kasayı parolayla açarken bu dosya da gerekir. Yedeğini kasanın dışında saklayın. |
| Sıkıştır | Kasayı küçültür | |
| Reed-Solomon koruması | Diskte bozulan veriyi onarır (16.320 baytlık her blokta 512 ardışık bayta kadar) | Kasa ~%7 büyür. Stealth moduyla birlikte kullanılamaz. |
| Stealth modu | Kasanın başlığını da şifreler. Dosya rastgele bayt gibi görünür ve her adı taşıyabilir. | Argon2id 64 MiB, 3 tekrar ve 4 şeritte sabittir. |
| Sabit kasa boyutu | Kasayı seçtiğiniz boyuta rastgele veriyle tamamlar, içeriğin gerçek boyutu anlaşılmaz | 1–65536 MiB. İçerik bu boyuta sığmalı. |
| Parçalara böl | Kasayı `.vault.001`, `.vault.002` … dosyalarına yazar | FAT32 diskler için 4000 MiB seçin. |
| Hariç tutulacaklar | `*.log`, `cache/` gibi desenlere uyan dosyaları atlar | `.rpmignore` dosyalarındaki kurallar da uygulanır. |
| Gizli kasa | Aynı dosyanın içine ikinci bir kasa saklar | Sabit kasa boyutu gerekir. Sonraki bölüme bakın. |
| Şifreledikten sonra kaynakları sil | Asıl dosyaların üzerine yazıp siler | SSD’lerde fiziksel silme garanti edilmez. |

Reed-Solomon veya Stealth kullanan bir kasanın anahtarı sonradan ancak içerik yeniden şifrelenerek değiştirilebilir, [Parolayı değiştirme](#parolayı-değiştirme) bölümüne bakın. Sabit boyutlu bir kasanın anahtarı değiştirilemez.

**Büyük kasalar:** Bir kasa en fazla 500.000 dosyada 16 TiB içerik alabilir. 4.12.0’dan önceki sürümler içeriği 64 GiB’ı aşan kasaları açamaz. Böyle bir kasa oluştururken program bunu söyler.

**Profiller:** Sayfanın sağ üstündeki **Profil** menüsü seçenekleri birlikte ayarlar. Hazır olanlar *Günlük yedek*, *Uzun ömürlü arşiv* ve *En yüksek gizlilik*. Kendi seçeneklerinizi de bir adla kaydedebilirsiniz. Parola ve kurtarma cümlesi profile kaydedilmez.

## Gizli kasa

Gizli kasa, aynı `.vault` dosyasının içinde duran ikinci bir kasadır. Normal parola yalnızca görünen dosyaları, gizli parola yalnızca gizli dosyaları açar. Dosyaya bakan biri gizli bir kasa olup olmadığını anlayamaz.

1. **Seçenekler** içinde **Gizli kasa** anahtarını açın ve sabit bir kasa boyutu seçin. İki bölüm birlikte bu boyuta sığmalıdır.
2. Gizli dosyaları ekleyin ve normal paroladan **farklı** bir gizli parola yazın. İsterseniz ayrı bir anahtar dosyası seçin.

24 kelime yalnızca görünen kasayı açar. Gizli kasanın kurtarma cümlesi yoktur, bu yüzden gizli parolayı unutursanız o dosyalara ulaşamazsınız. **Çöz**, **İncele** ve **Kasa karşılaştırma** hangi bölümü açacağını yazdığınız paroladan anlar.

```sh
# Sabit 50 MiB kasa içinde görünen ve gizli bölüm
./rpm-encrypter-cli encrypt ./Belgeler --container-mb 50 --hidden ./GizliDosyalar --hidden-keyfile ./gizli.key

# Betiklerde: ilk satır normal parola, ikinci satır gizli parola
printf "NormalParola!\nGizliParola!\n" | ./rpm-encrypter-cli encrypt ./Belgeler --container-mb 10 --hidden ./GizliDosyalar --password-stdin
```

## Kasayı açma

Kasayı **Kasa → Çöz** ekranına bırakın, parolayı yazın ve **Çöz** düğmesine basın. Kasa bir anahtar dosyasıyla şifrelendiyse onu da seçin. Dosyalar kasanın kendi klasörüne çıkar. Başka bir yer seçmek veya yalnızca bazı dosyaları çıkarmak için **Seçenekler** bölümünü açın.

- **Parolayı unuttuysanız** **24 kelime kullan** bağlantısına tıklayın ve 24 kelimeyi sırasıyla yazın. Payları kullanıyorsanız her satıra bir pay (`RPM-S1-...`) yazın.
- **Bölünmüş kasada** `.vault.001` dosyasını seçin. Bütün parçalar aynı klasörde durmalıdır.
- **Birden çok kasayı** birlikte açabilirsiniz. Hepsi aynı parolayla denenir.

Çıkan dosyalar şifresizdir.

## Kasanın içine bakma

**Kasa → İncele** kasayı tamamen açmadan içindekileri gösterir.

- **İçeriği göster:** Parolayı yazıp basın. Dosyaları ağaç veya liste olarak gezebilir, ada, türe ve boyuta göre süzebilirsiniz.
- **Önizleme:** Bir dosyanın yanındaki **Önizle** düğmesi metni, görseli veya ikili dosyayı gösterir (en çok 16 MiB). Dosya yalnızca bellekte açılır, diske yazılmaz.
- **Seçilenleri çıkar:** İşaretlediğiniz dosya ve klasörleri çıkarır.
- **Yapıyı denetle:** Parola istemez. Kasanın yapısına, onarılabilir bozulmalara ve SHA-256 değerine bakar. İçeriğin şifresini doğrulamaz.
- **Diğer işlemler (⋯):** Reed-Solomon korumalı bir kasayı parolasız onarır, denetimi veya onarımı kuyruğa ekler.

## Kasaya dosya ekleme, silme veya eşitleme

**Kasa → İncele** ekranında **Dosya ekle, sil veya eşitle** bölümünü açın. Eklenecek dosyaları seçin, silinecekleri her satıra bir tane yazın ve **Kasayı güncelle** düğmesine basın. Dosya listesinde işaretlediklerinizi **Kasadan sil...** ile bu bölüme aktarabilirsiniz.

Dosyalar diske şifresiz yazılmaz. Kasa her güncellemede yeni bir anahtar ve yeni 24 kelime alır. Eski kelimeler geçerli kalsın isterseniz **Eski 24 kelime geçerli kalsın** seçeneğini açın. Sabit boyutlu ve gizli kasalar güncellenemez. Stealth kasa için yeni bir dosya seçmeniz gerekir.

### Klasörle eşitleme

**Klasörle eşitle**, kasadaki bir klasörü bilgisayarınızdaki klasörle aynı yapar. Düzenli yenilediğiniz yedekler için kullanışlıdır. Klasörü seçin ve **Değişiklikleri göster** düğmesine basın. Hangi dosyaların ekleneceğini, değişeceğini ve silineceğini görürsünüz. Kasa ancak onayladıktan sonra değişir.

- Kasadaki aynı adlı klasör kullanılır. Adı farklıysa **Kasadaki klasör** alanına yazın. Tek nokta (`.`) bütün kasa demektir.
- Bir dosyanın değiştiği boyut ve tarihinden anlaşılır. Klasörden yalnızca yeni ve değişen dosyalar okunur.
- Dışlanan dosyalar, bağlantılar ve o klasörün dışındaki her şey kasada kalır. Boş veya bulunamayan klasör reddedilir, bu yüzden takılı olmayan bir disk yedeğinizi boşaltamaz.
- Kasanın tamamı yeniden yazılır, bu yüzden büyük bir kasada küçük bir değişiklik bile zaman alır.

## Parolayı değiştirme

**Kasa → Anahtar değiştir** ekranında kasayı seçin, şimdiki parolayı ve yeni parolayı yazın, **Anahtarı değiştir** düğmesine basın. Anahtar dosyasını koruyabilir, değiştirebilir veya kaldırabilirsiniz.

Başka seçenek açmazsanız yalnızca standart kasalarda çalışır. İçerik yeniden şifrelenmez ama dosya kopyalanır, bu yüzden diskte yaklaşık bir kasa kadar boş yer gerekir. Yeni parola **Ayarlar**’daki Argon2id değerlerini kullanır. Kasanın kendi değerleri daha yüksekse onlar korunur.

> **Güvenlik notu:** İçeriği şifreleyen anahtar (DEK) ve 24 kelime aynı kalır. Kasanın eski bir kopyasını ve eski parolayı veya 24 kelimeyi ele geçiren biri kasayı yine açabilir.

**Parola veya 24 kelime sızdıysa** **İçeriği de yeniden şifrele** seçeneğini açın. Bütün dosyalar yeni bir anahtarla yeniden şifrelenir, kasa yeni 24 kelime alır ve diske şifresiz hiçbir şey yazılmaz. Kasanın daha önce aldığınız kopyaları eski parolayla açılmaya devam eder, bu yüzden onları silin. Reed-Solomon kasalarda ve yeni bir dosya seçerseniz Stealth kasalarda da çalışır. Sabit boyutlu veya gizli bir kasayı çözüp yeniden şifrelemeniz gerekir.

## Araçlar

**Parola üretici:** Rastgele parola veya kelimelerden oluşan bir parola üretir. Alana kendi parolanızı yazarsanız gücünü görürsünüz. Kopyalanan parola 30 saniye sonra panodan silinir. **Şifrele'de kullan** parolayı doğrudan aktarır.

**Anahtar dosyası üretici:** Rastgele bir anahtar dosyası kaydeder. Var olan bir dosyanın üzerine yazmaz.

**Kurtarma paylaşımı (Shamir):** Elinizdeki 24 kelimeyi paylara böler, her pay için QR kodlu yazdırılabilir bir kart kaydeder veya payları yeniden 24 kelimeye birleştirir. Her üretim yeni bir settir. Farklı setlerin payları birlikte çalışmaz.

**Kasa karşılaştırma:** İki kasanın veya bir kasayla bir klasörün farklarını gösterir. Klasör seçmek için **Klasörle karşılaştır** bağlantısına tıklayın. Eklenen ve silinen dosyalar A’dan B’ye göre yazılır. Yalnızca ad, boyut ve tarih karşılaştırılır, bu yüzden “değişmeyen” sonucu içeriğin aynı olduğunu kanıtlamaz. Aynı kasanın görünen ve gizli bölümlerini de karşılaştırabilirsiniz.

```sh
./rpm-encrypter-cli diff ./onceki.vault ./sonraki.vault
./rpm-encrypter-cli diff ./onceki.vault ./yerel-klasor --ignore-mtime
```

Komut `--json`, `--no-rpmignore`, `--keyfile-a`, `--keyfile-b`, `--recovery-a` ve `--recovery-b` seçeneklerini de kabul eder. Kasa ve klasör iki sırada da verilebilir.

**Klasör denetimi:** Bir klasördeki bütün kasalara parolasız bakar. Eksik parçaları, bozulmaları, yarım kalmış işlemleri ve geride kalmış geçici dosyaları listeler. **Denetle** hiçbir şeyi değiştirmez. **Denetle ve onar** yalnızca Reed-Solomon ile onarılabilen kasaları düzeltir. Adı değiştirilmiş Stealth kasalar için **Bütün dosyalara bak** seçeneğini açın. Listedeki `.rpm_tmp_*` ve `.rpm_unpack_*` girdileri şifresiz veri içerebilir. Denetim türlerini yazar ama onları silmez. Çalışan bir işlem yoksa siz silin ve Geri Dönüşüm Kutusu’nu boşaltın.

**Kasayı böl veya birleştir:** Var olan bir kasayı parçalara ayırır veya parçaları tek dosyada birleştirir. Bölünmüş bir kasayı açmak için önce birleştirmeniz gerekmez.

Karşılaştırma ve denetim sonuçlarını **Raporu kaydet** menüsüyle HTML, CSV veya JSON olarak kaydedebilirsiniz. Raporda dosya yolları açık metin olarak durur.

### Yarım kalan parçalı kasayı kurtarma

Bölünmüş bir kasa güncellenirken, onarılırken veya anahtarı değiştirilirken bilgisayar kapanırsa parçalar eksik kalabilir. Klasörü **Klasör denetimi** ile denetleyin ve yarım kalan işlemin yanındaki **Parçaları kurtar** düğmesine basın (komut satırında `rpm-encrypter-cli split-recover <herhangi bir parça>`).

- Yeni sürüm tamamlanmamışsa önceki kasa geri gelir ve önceki parolasıyla açılır.
- Bütün yeni parçalar yerindeyse yeni sürüm kalır ve yarım kalan işlemdeki parolayla açılır. Eski parçalar yanında `.rpm_bak_*` dosyaları olarak durur. Bunlar hâlâ önceki parolayla açılır ve kasadaki bir sonraki değişiklikte silinir.

Mesaj hangi sürümün kaldığını söyler.

## Kuyruk ve oturumu temizleme

Bir iş sürerken **Kuyruğa ekle** düğmesiyle sıraya yeni işler koyabilirsiniz. **Etkinlik** düğmesi bekleyen işleri ve son mesajları gösterir. İşlerin sırasını orada değiştirebilir, kuyruğu duraklatabilirsiniz.

**Oturumu temizle** (`Ctrl+L`) uygulamadaki parolaları, 24 kelimeyi, önizlemeyi, dosya listelerini, sonuçları ve bekleyen işleri siler. Uygulama boşta kalınca bunu kendiliğinden yapar (varsayılan 5 dakika). Çalışan bir iş varken beklenir. Panonuzdaki içeriğe dokunulmaz.

## Ayarlar

Değişiklikler hemen kaydedilir, ayrıca bir kaydet düğmesi yoktur.

- **Genel:** Tema, dil, yazı ve düğme boyutu (%80–150), boşta kalınca temizleme süresi ve iş bitince görev çubuğunda uyarı.
- **Şifreleme:** Yeni kasaların sıkıştırılması, silinen kaynakların üzerine kaç kez yazılacağı ve işlemci kullanımı.
- **Parola koruması (Argon2id):** Bellek (19–256 MiB), tekrar (2–10) ve şerit (1–16). Büyük değerler parola tahminini zorlaştırır, kasayı açmak da uzar. **Ölç** düğmesi, kasanın seçtiğiniz sürede açılacağı değerleri bulur. Değerler ancak **Uygula** düğmesine basarsanız değişir ve var olan kasaları etkilemez.
- **Windows sağ tık menüsü:** Dosya ve klasörlerin sağ tık menüsüne **Encrypt with RPM Encrypter** seçeneğini ekler ve `.vault` dosyalarını çift tıklamayla açar. Yönetici izni gerekmez. Aynı satırdan kaldırabilirsiniz.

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

# Kasadaki klasörü yerel klasörle aynı yap: önce bak, sonra uygula (--yes soruyu atlar)
./rpm-encrypter-cli update ./Belgeler.vault --sync ./Belgeler --dry-run
./rpm-encrypter-cli update ./Belgeler.vault --sync ./Belgeler
./rpm-encrypter-cli update ./Belgeler.vault --sync ./Belgeler-2026 --vault-folder Belgeler --exclude "*.tmp"

# Kurtarma cümlesiyle güncelle ve yeni parola belirle (anahtar dosyalı kasada son iki seçenekten biri gerekir)
./rpm-encrypter-cli update ./Belgeler.vault --add ./2026-fatura.pdf --recovery --new-keyfile ./yeni.key   # veya --clear-keyfile

# Bu bilgisayar için Argon2id KDF kalibrasyonu yap, kriptografik keyfile veya Diceware parolası üret
./rpm-encrypter-cli bench-kdf --target-ms 1000
./rpm-encrypter-cli keyfile -o ./anahtar.key --bytes 4096
./rpm-encrypter-cli password --diceware --words 6

# Parola istemeden yapısal bütünlük + SHA-256 kontrolü (RS kasalarda --threads desteklenir)
./rpm-encrypter-cli inspect ./Belgeler.vault --integrity-only --threads 4

# Aynı anahtar dosyasını kullanarak parolayı değiştir (yalnızca standart kasalarda)
./rpm-encrypter-cli rekey ./Belgeler.vault --keyfile ./anahtar.key

# Sızıntıdan sonra: içeriği yeni bir anahtar ve yeni 24 kelimeyle yeniden şifrele (Stealth kasada -o gerekir)
./rpm-encrypter-cli rekey ./Belgeler.vault --full --recovery-sheet ./yeni-kelimeler.html
```

`encrypt`, `decrypt`, `inspect`, `repair` ve `diff` komutlarında `--threads <0..=64>` seçeneği sınırlı bellekli paralel AEAD ve Reed-Solomon boru hattı iş parçacığı sayısını belirler (`0` = otomatik çekirdek tespiti, `1` = tek iş parçacığı). `encrypt` ve `decrypt` komutlarında `--progress` seçeneği, hız ve tahmini kalan süre bilgilerinin standart hata akışına (`stderr`) ne zaman yazılacağını belirler. `auto` varsayılandır ve yalnızca etkileşimli terminalde gösterir. `always` çıktı yönlendirilse de gösterir. `never` ilerleme bilgisini kapatır.

```sh
./rpm-encrypter-cli decrypt ./Belgeler.vault --keyfile ./anahtar.key --progress always
```

Windows’ta `--exclude` hem `alt/dosya.txt` hem `alt\dosya.txt` yazımını kabul eder. `.rpmignore` dosyalarında klasörleri yalnızca `/` ayırır, `\` ise sonraki karakteri kaçışlar. Hiçbir şeyle eşleşmeyen dışlama için uyarı gösterilir.

**Boru ile parola verme:** `--password-stdin` her parola için bir satır okur. Windows PowerShell, gönderilen metnin başına görünmez bir bayt sırası işareti (BOM) koyabilir. Program bunu yok sayar. 4.10.4’ten önceki sürümler işareti yeni parolanın parçası yapıyordu. Böyle bir kasa aynı betikle açılmaya devam eder ve bir not, parolayı `rekey` ile yeniden belirlemenizi önerir.

**Betiklerde `--sync`:** `--password-stdin` ile program soru soramaz, bu yüzden `--yes` veya `--dry-run` ekleyin. Hiçbir şey değişmediyse kasa yazılmaz ve 24 kelimesi aynı kalır. Yalnızca boş klasörlerin değişmesi değişiklik sayılmaz.

**Bağlantılar ve dosya adları:** Klasördeki bağlantılar uyarıyla atlanır. Yalnızca bağlantı seçerseniz şifreleme başlamaz, gerçek klasörü seçin. Sisteminizin oluşturamadığı bir ad, örneğin Windows’ta `nul`, şifreleme başlamadan reddedilir. Linux’ta oluşturulan bir kasada `a:b.txt` gibi Windows’un oluşturamadığı adlar bulunabilir. Böyle bir dosyayı `cat` ile okuyun veya kasayı Linux’ta çıkarın.

**Boş alan:** Hedef diskte yer yetmeyebilecekse program yazmaya başlamadan önce uyarır, sonra devam eder. Kasayı yerinde değiştirmek yeni kopyanın tamamı kadar boş yer ister, çünkü yeni kasa bitene kadar eskisi silinmez. Disk dolarsa komut hata verir, eski kasa ve dosyalarınız olduğu gibi kalır.

**Komutu durdurma:** Durdurmak için Ctrl+C’ye bir kez basın. Komut geçici dosyalarını siler ve `130` koduyla çıkar. İkinci kez basarsanız hemen çıkar, bu durumda çözülmüş dosyalar içeren bir `.rpm_unpack_*` klasörü kalabilir. Yarım kalan çözülmüş dosyaların silinmeden önce üzerine yazılır. Konsol penceresini kapatırsanız dosyalar yalnızca silinir, çünkü Windows birkaç saniye tanır. `--wipe` sırasında durdurursanız o an üzerine yazılan dosya yine silinir, kalan kaynak dosyalar sağlam kalır. Çıkış kodları: `0` başarılı, `1` hata (silinemeyen kaynak dosya dahil), `2` yanlış kimlik bilgisi veya komut kullanımı, `130` Ctrl+C ile durdurma.

## Windows için WinGet manifesti oluşturma

Windows ZIP paketini ve `SHA256SUMS.txt` dosyasını `dist/` klasörüne koyun. Proje kökünde PowerShell ile aşağıdaki komutları çalıştırın. Betik, manifestleri `dist/winget/RPM147.RPMEncrypter/4.12.0/` klasörüne yazar.

```powershell
.\packaging\winget\generate-manifests.ps1 -Version 4.12.0
winget validate --manifest .\dist\winget\RPM147.RPMEncrypter\4.12.0
```

WinGet’e gönderim adımları için paketleme belgesine bakın. [WinGet paketleme belgesi](../packaging/winget/README.tr.md)

## SSD ve güvenli silme

SSD ve USB belleklerde **güvenli silme** seçeneği eski verilerin fiziksel olarak silinmesini garanti edemez. Yedekler ve eşitlenen klasörler de şifresiz kopyalar içerebilir. Hassas dosyalarla çalışıyorsanız en baştan tam disk şifrelemesi kullanın. [Güvenlik ayrıntıları](../SECURITY.tr.md)
