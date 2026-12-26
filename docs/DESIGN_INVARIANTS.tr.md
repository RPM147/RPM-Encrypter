# Tasarım Değişmezleri ve Mühendislik Kuralları

> [English](DESIGN_INVARIANTS.md) (varsayılan) · **Türkçe** · Format Yapısı: [ARCHITECTURE.tr.md](../ARCHITECTURE.tr.md) · Tehdit Modeli: [SECURITY.tr.md](../SECURITY.tr.md)

Bu belge, RPM Encrypter (`v4.4.0+`) için **taviz verilemez mimari, kriptografik ve yönetim değişmezlerini** kayıt altına alır. Yeni özellikler, refaktörler veya otomatik ajan değişiklikleri; bilinçli ve onaylı bir ana biçim sürüm artışı (`VAULT_VERSION > 5`) yapılmadığı sürece aşağıdaki tüm kuralları korumak zorundadır.

---

## Kriptografik ve Biçim Değişmezleri

### `INV-01` — Vault Format v5 (`v4.4.0+`) Geriye Dönük Uyumluluk
- Yayımlanmış `v4.4.0+` sürümleriyle oluşturulmuş tüm kasalar (Standart, Sıkıştırılmış, Keyfile, Dolgulu, Gizli `RPMH`, Stealth ve Reed-Solomon `RPMR`) gelecekteki sürümlerde **birebir aynı biçimde doğrulanabilmeli, incelenebilmeli, onarılabilmeli ve çözülebilmelidir**.
- `v5` içindeki gelecek eklemeler kesinlikle geriye dönük eklemeli olmalı (veya yeni açık alan/imza sürümlerine bağlanmalı) ve birleştirmeden önce dondurulmuş altın kasa örnekleriyle test edilmelidir.

### `INV-02` — Doğrulanmamış Düz Metin Çıkışına Sıfır İzin
- Diske çözme işlemleri **yalnızca** kardeş gizli geçici klasöre (`.rpm_unpack_*.part`) açmalı ve son AEAD parçası (`final_flag == 1`) doğrulandıktan sonra atomik olarak hedefe taşımalıdır. Hata veya iptalde hedefte düz metin bırakılmadan geçici alan temizlenir.
- RAM-içi önizleme (`Kasa -> İncele -> Önizle`, varsayılan sınır `16 MiB`), bölmenin **tüm akışı** son AEAD parçasını doğrulayana kadar çözülmüş içeriği göstermemelidir.
- **CLI'da `--password` bayrağı yoktur** ve güvenilmeyen başlıklardan sınırsız bellek/KDF ayırması yapılamaz (JSON başlığı `MAX_HEADER_SIZE = 1 MiB` ile sınırlıdır, KDF parametreleri doğrulanır).

### `INV-03` — Tek-Geçiş Akış ve Sınırlı O(1) Bellek
- Şifreleme, çözme, inceleme, doğrulama ve Reed-Solomon onarımı parça parça / blok blok akışla (`O(chunk_size)` veya `O(RS_BLOCK_WIRE_SIZE)` bellek) çalışmalı; çok gigabaytlı kasalar asla bütün hâlinde RAM'e alınmamalıdır.
- Çözme, RS onarımı ve Stealth doğrulaması **tek okuma geçişinde (~`1×` I/O)** tamamlanmalı; akış çözmeden önce tüm dosyayı baştan sona okuyan ikinci bir ön-tarama geçidi eklenmemelidir.

### `INV-04` — Stealth Modu ile Reed-Solomon Kesin Karşılıklı Dışlaması
- `--stealth` ve `--reed-solomon` seçenekleri çekirdek, depolama, CLI ve GUI katmanlarında **her zaman birbirini dışlamalı** ve anında hata vermelidir.
- **Neden:** RS parite blokları sıfır-sendromlu matematiksel yapı ve `RPMR` başlığı üretir; bu da Stealth Modunun tekdüze rastgele baytlardan ayırt edilememe (1. katman inkar edilebilirlik) özelliğini bozar.

### `INV-05` — Stealth Sabit Güvenlik Profili ve Sıfır Geçici Dosya İzi
- Üretimde tüm Stealth kasaları (dolgusuz, dolgulu, gizli), kullanıcı KDF ayarlarından bağımsız olarak sabit `STEALTH_KDF_PARAMS` (`Argon2id 64 MiB / 3 yineleme / 4 paralellik`) kullanmalıdır (çünkü başlıkta KDF bilgisi taşınmaz).
- Yanlış parola, yanlış/eksik keyfile, bozuk veri veya kısa dosya hataları tekdüze biçimde `AuthenticationFailed` döndürerek keyfile ya da gizli bölme varlığını sızdırmamalıdır.
- Parolasız bütünlük kontrolü (`inspect --integrity-only` / GUI), `RPMV`/`RPMR` imzası taşımayan dosyalarda yalnızca dosya boyutu ve `SHA-256` hesaplamalıdır.
- Stealth oluşturma doğrudan özel yeni hedefe (`create_new`) yazarak `.rpm_tmp_*` geçici dosya izini önler; hata durumunda kısmi çıktıyı siler.

### `INV-06` — Makul İnkar Edilebilirlik Eşitliği ve `rekey` Kısıtı
- Standart dolgulu kasalar ile içinde gizli bölme (`RPMH`) bulunan kasalar bit düzeyinde birebir aynı açık `VaultHeader` düzenini (sıfır gizli bölme bayrağı), aynı hata davranışını ve `OsRng` dolgu dağılımını paylaşmalıdır.
- Dolgulu, Gizli, Stealth ve Reed-Solomon kasaları düz `rekey` işlemini `UnsupportedOperation` ile reddetmelidir (hem inkar edilebilirliği hem de RS parite bütünlüğünü korumak için). `rekey --full` ve `update` kasanın tamamını yeniden yazar, bu yüzden dolgusuz Reed-Solomon kasaları ve yeni bir dosyaya yazmak şartıyla dolgusuz Stealth kasaları kabul eder. Dolgulu ve gizli kasaları tek ve aynı hatayla reddetmelidir.

---

## Uygulama, Güvenlik ve Yönetim Değişmezleri

### `INV-07` — Saf-Rust Güvenliği, Bellek Sıfırlama, Çevrimsiz Mimari ve Sıfır Telemetri
- Paket bağımlılığı kesin çevrimsizdir: `rpm-core` -> `rpm-storage` -> {`rpm-cli`, `rpm-gui`}.
- Saf-Rust protokol/hata düzeltme modülleri (`crates/rpm-core/src/rs.rs`) `#![forbid(unsafe_code)]` uygular. `rpm-core` içinde `unsafe` FFI yalnızca `zeroize` / `Zeroizing` korumalı `SecretKey` içindeki bellek kilitlemeyle (`VirtualLock`/`mlock`) sınırlıdır. `rpm-storage` içinde ise işletim sisteminin dosya, kilit, izin, kabuk ve konsol çağrılarını saran küçük ve belgelenmiş yardımcılarla sınırlıdır.
- Tüm bağımlılıklar `cargo-deny` (`deny.toml`) lisans/güvenlik açık/crates.io kurallarından geçmeli ve `Cargo.lock` `--locked` ile kilitli kalmalıdır.
- Sıfır telemetri, sıfır analiz ve sıfır ağ bağlantısı.

### `INV-08` — Kötü Niyetli Arşiv Çıkarma Sınırları
- Hem diske çıkarma hem RAM-içi önizleme her tar girdisini yol atlamasına (`..`, kök yol, Windows sürücü harfi, NUL baytı) karşı temizlemeli, sembolik/sabit bağlantıları atlamalı/reddetmeli, hedef kasa dosyasının kendi içine paketlenmesini engellemeli ve `UnpackLimits` sınırlarını (`max_path_depth = 128`, `max_file_count = 500_000`, `max_total_bytes = 16 TiB`) zorunlu kılmalıdır. Çıkarma, `64 GiB` üzerinde doğrulanmış meta verinin bildirdiğinden fazla bayt yazmamalıdır. İçeriği `64 GiB`’ı aşan bir kasa `4.12.0` öncesi sürümlerde açılmaz, böyle bir kasa oluşturulurken bu söylenmelidir.
- Hangi dosya adlarının kullanılabileceğine sabit bir liste değil, işletim sistemi karar verir. Şifreleme, bu sistemin yeniden çıkaramayacağı bir adı reddetmelidir. `update` ad kurallarını yalnızca eklenen dosyalara uygular, kasadaki eski adlar onu hiçbir zaman engellemez.

### `INV-09` — CI Kapıları, Bağımlılık Denetimi ve Tek Geliştirici `main` Güvenli Modu
- CI; `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace --lib`, `cargo test --locked --workspace` (Windows + Linux) ve `cargo-deny` denetimlerini koşar.
- Her sürümden önce `hardening.yml` aday commit’te geçmelidir: exFAT, FAT32, SMB, NFS, SSH ve FUSE disklerinde süreç hataları ve zorla kapatma, yazma sırasında diski ayırma, dolu diskler, kapsam izleyen fuzz testi ve Linux penceresi. `fuzz/` paketi workspace dışında kalır, böylece programa fuzz bağımlılığı girmez.
- Bütün iş akışlarındaki üçüncü taraf eylemler bir commit’e sabitlenmelidir. Yayın derlemesi önbellek kullanmamalıdır.
- Bağımlılık güncellemeleri otomatik Dependabot PR dalları açılmadan doğrudan `main` üzerinde `cargo update` ile yapılır; her gönderimde ve her hafta `cargo-deny` güvenlik açığı, lisans ve kaynak denetimini zorunlu kılar.
- **GitHub `main` Dal Koruması (Tek Geliştirici Güvenli Mod):** **Repository Settings -> Rules -> Rulesets** altında **Default branch (`main`)** için **Restrict deletions** ve **Block force pushes** kuralları **Active** tutulur; böylece normal push akışı yavaşlamadan geçmiş silme/ezme kazaları önlenir.

### `INV-10` — Yerinde Değiştirme, Silme ve Kesinti
- Yerinde `update`, `rekey` ve `repair` kasanın kendi dosyasını kilitlemeli (yan dosya yok), yalnızca bütün girdiler hâlâ aynı ve değişmemişse yayımlamalı, dosya izinlerini korumalı ve son bileşendeki sembolik bağlantıyı gerçek dosyaya kadar izlemelidir.
- Yeni kasa yayımlandıktan sonraki temizlik sorunları sonucu hataya çevirmemeli ve kurtarma kelimelerini gizlememelidir. O ana kadar parçalı kasa günlüğü önceki parçaları geri yükleyebilmelidir. Disk yeniden takılmış veya dosya sistemi dosya kimliklerini değiştirmiş olsa da bu geçerlidir. Kurtarma, bütün parçaları yerinde olan yeni bir sürümü silmemelidir ve yedek parçaları hiçbir zaman silmez. Önceki bir parça tek bir yeniden adlandırmayla taşınır, bir ad ekleyip diğerini silerek değil.
- Anahtar Değiştir, `--full` ile veya onsuz, kasanın Argon2id bellek veya yineleme değerini düşürmemelidir.
- `update --sync` yazmaya başlamadan önce her silmeyi göstermeli veya bildirmeli, bir dosyayı kasadan ancak klasörde gerçekten yoksa silmelidir. Dışlanan, atlanan veya okunamayan dosyalar ile boş veya bulunamayan klasör hiçbir zaman silme sayılmamalıdır. Klasör onaylanan plana artık uymuyorsa kasa değişmeden kalır.
- Disk dolarsa komut hata vermeli, eski kasayı ve kaynakları değiştirmemeli, geçici dosya bırakmamalıdır. Boş alan kontrolü yalnızca uyarır, işlemi engellememelidir.
- Kaynak dosyanın üzerine yazma başladıysa iptal, süren geçişi bitirip dosyayı silmelidir. Kaynak ya sağlamdır ya da silinmiştir. `--wipe` yalnızca kurtarma çıktısı yazıldıktan sonra başlar.
- Ctrl+C ve pencere kapatma, süreç bitmeden geçici klasörlerin silinmesine izin vermelidir. Yalnızca ikinci istek hemen çıkabilir. Sistem süreci sonlandırmak üzereyse geçici dosyalar üzerine yazılmadan hemen silinmelidir.
