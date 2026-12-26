# RPM Encrypter

[![CI](https://github.com/RPM147/RPM-Encrypter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/RPM147/RPM-Encrypter/actions/workflows/ci.yml)

**Dil / Language:** [English](README.md) (varsayılan) · **Türkçe**

RPM Encrypter; **Parçalı AES-256-GCM** (`Vault Format v5`), **Argon2id** anahtar türetme, isteğe bağlı **anahtar dosyası (keyfile) iki faktörlü bağlama** ve bellekte kesin sıfırlama (`zeroize` + `VirtualLock`/`mlock`) kullanan **Saf-Rust, yalnızca yerel** bir dosya şifreleme aracıdır.

Her şey tamamen yerel çalışır; sıfır telemetri, bulut hesabı veya ağ bağlantısı içermez. Emekliye ayrılmış Python + Flet (`Vault Format v4`) kod tabanı önceki Git geçmişinde korunmaktadır.

[Kullanım Kılavuzu (Türkçe)](docs/USER_GUIDE.tr.md) · [User Guide (English)](docs/USER_GUIDE.md) · [Değişiklik Günlüğü (Türkçe)](CHANGELOG.tr.md) · [Changelog (English)](CHANGELOG.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/start-tr.png" width="49%" alt="Açılış ekranı: dosya veya klasör bırakın">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/encrypt-tr.png" width="49%" alt="Bir klasör ve parolayla Şifrele ekranı">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/inspect-tr.png" width="49%" alt="Bir kasanın dosyalarını gösteren Kasa ekranı">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/tools-tr.png" width="49%" alt="Parola üreticiyle Araçlar ekranı">
</p>

## Temel Özellikler

- **Parçalı Kimlik Doğrulamalı Şifreleme ve Çok Çekirdekli Boru Hattı (Vault Format v5):** Düz metin akışları kasa bağlamına, parça dizinine, son parça bayrağına ve düz metin uzunluğuna bağlı bağımsız `1 MiB` AEAD parçaları hâlinde şifrelenip doğrulanır; sabit sınırlı bellekli (`8 MiB` tampon bütçeli) çok çekirdekli AEAD ve Reed-Solomon boru hattıyla hızlandırılır (CLI `--threads <0..=64>` veya GUI **Ayarlar**). Her parça açma hattına girmeden önce RAM’de doğrulanır; çözülen dosyalar gizli kardeş hazırlık klasöründe (`.rpm_unpack_*.part`) bekletilir ve yalnızca son parça doğrulandıktan sonra hedefe atomik olarak taşınır (hata veya iptalde üzerine yazılıp silinir).
- **Sıfır Geçici Düz Metin Dosyası:** Paketleme ve açma işlemleri diske ara `.zip`/`.tar` dosyası yazmadan bellekteki sınırlı boru (pipe) üzerinden doğrudan Parçalı AEAD akışına bağlanır.
- **Kesin Bellek Sıfırlama:** Parolalar, keyfile özetleri, DEK’ler ve parça tamponları bellekten düşerken sıfırlanır (`zeroize`) ve mümkün olan en iyi çabayla takas dosyasına karşı kilitlenir (Windows’ta `VirtualLock`, Unix’te `mlock`).
- **İsteğe Bağlı Anahtar Dosyası (Keyfile) İki Faktörlü Açılış:** Kasanızı boş olmayan herhangi bir anahtar dosyasına (SHA-256 özeti alınıp Argon2id anahtarıyla HKDF üzerinden karıştırılarak) bağlayın.
- **24 Kelimelik BIP-39 Kurtarma Cümleleri, Shamir `M-of-N` Payları ve Çevrimdışı Yazdırılabilir Kartlar (SVG QR'lı):** Parola slotundan ayrı saklanan acil durum kurtarma anahtarı slotu; gömülü saf Rust `<svg>` QR kodlu (A4 ve US Letter tek sayfa uyumlu), sıfır JavaScript’li, CSP kilitli çevrimdışı HTML kurtarma kartı (`--recovery-sheet` / `recovery-sheet`) ve saf Rust **Shamir's Secret Sharing (`M-of-N`)** payları (`recovery-shares split` / `combine`, `encrypt --recovery-shares 2/3` veya GUI **Araçlar → Kurtarma paylaşımı (Shamir)**) sunar. **Çöz**, **İncele**, **Güncelle** veya **Karşılaştır** ekranlarına doğrudan `M` pay yapıştırarak 24 kelimeyi diske yazmadan kasayı açabilirsiniz.
- **Diskte Sıfır Düz Metinle Kasa Güncelleme ve Klasör Eşitleme (`update`):** Sınırlı bellekli iki-borulu yeniden paketleme motoruyla (`rpm-encrypter-cli update` veya GUI **Kasa → İncele → Dosya ekle, sil veya eşitle**) dolgusuz mevcut kasalara diske tek bayt düz metin yazmadan dosya/klasör ekleyin, değiştirin veya glob ile kaldırın ya da kasadaki bir klasörü yerel klasörle aynı yapın (`update --sync`, uygulanmadan önce gösterilir); her güncellemede taze DEK ve `vault_id` üretilir, tekil/parçalı kasalar atomik güncellenir ve kurtarma anahtarı güvenle yenilenir veya `--keep-recovery` ile korunur.
- **`.rpmignore` / Glob Hariç Tutma, `--only` Globları ve Doğrulanmış RAM `cat`:** `.rpmignore`, `--exclude`, `--exclude-dev-junk` veya GUI **Şifrele → Seçenekler** ile geliştirici/sistem çöplerini (`target/`, `node_modules/`, `.git/`, `.DS_Store` vb.) şifrelemeden ve yerel klasör `diff` işleminden hariç tutun; `decrypt --only "*.pdf"` ile glob tabanlı çıkarma yapın ve `rpm-encrypter-cli cat` ile tek bir doğrulanmış dosyayı diske yazmadan `stdout`’a aktarın (son AEAD bloğu ve EOF doğrulanmadan sıfır bayt çıkar).
- **Cihaz KDF Kalibrasyonu, Keyfile/Diceware Üreticileri ve Audit/Diff Rapor Dışa Aktarımı:** İşlemcinize özel Argon2id kalibrasyonu yapın (`bench-kdf` / GUI **Ayarlar**), özel izinli (`0o600`/kullanıcıya özel DACL) kriptografik anahtar dosyaları (`keyfile`) ve BIP-39 Diceware parolaları (`password --diceware` / GUI **Araçlar**) üretin, GUI **Klasör denetimi** ve **Kasa karşılaştırma** sonuçlarını JSON, formül korumalı CSV veya çevrimdışı HTML olarak dışa aktarın.
- **O(1) Anahtar Değiştirme (Re-Key) ve Tam Yeniden Şifreleme:** Gigabaytlarca veri parçasını yeniden şifrelemek yerine yalnızca 32 baytlık DEK zarfını yeniden sararak parolaları ve/veya keyfile bağını güncelleyin. Sızıntıdan sonra `rekey --full` içeriği, diske düz metin yazmadan yeni bir DEK ve yeni kurtarma cümlesiyle yeniden şifreler.
- **Yerel Masaüstü Arayüzü + Sürükle-Bırak (`rpm-encrypter`):** `eframe`/`egui` ve `rfd` ile geliştirilmiştir. Dosyaları bırakın, parolayı yazın, gerisi tek düğme. Türkçe ve İngilizce, koyu ve açık tema, %80–150 ölçek. Kopyalanan parolalar 30 saniye sonra panodan silinir.
- **Operasyonel Güvenlik, Profiller ve Toplu Kuyruk (GUI):** Sistem panosuna dokunmayan hareketsizlikte otomatik kilit ve manuel oturum temizleme (`Ctrl+L`), parola saklamayan hazır ve özel **profiller**, sabit boyuta sığmayan dosyalar için başlamadan önce uyarı, işlem sonrası **Klasörde göster** / **Doğrula** düğmeleri ve **Etkinlik** panelinde sıralı iş kuyruğu içerir.
- **Kasa Gezgini, Seçici Çıkarma ve Gelişmiş RAM-İçi Önizleme:** GUI **Kasa → İncele** ekranında ağaç veya liste görünümüyle üç durumlu klasör seçimi, tür/boyut filtreleri ve seçici çıkarma yapın (veya CLI’da stage-and-swap korumalı tekrarlanabilir `decrypt --only <YOL>` bayrağını kullanın). `16 MiB`’a kadar dosyaları diske dokunmadan tamamen RAM’de önizleyin — satır numaralı ve `Ctrl+F` aramalı UTF-8 metinler, yakınlaştırma ve kayıpsız `90°` döndürmeli görseller, ikili dosyalar için ise salt okunur Hex + ASCII görünümü desteklenir.
- **Parçalı Kasa Bölme / Birleştirme (Sanal `Read + Seek`):** Büyük kasaları FAT32 (`4000 MiB`) veya yükleme sınırları için CLI (`--split-mb` / `split` / `join`) ya da GUI **Şifrele → Seçenekler** ve **Araçlar** ile numaralı parçalara (`.vault.001`, `.vault.002`, ...) bölün. `decrypt`, seçici çıkarma, RAM önizleme, `inspect`, `diff`, `rekey` ve Reed-Solomon `repair`; en fazla bir açık dosya tanıtıcısı kullanarak ve diske geçici birleştirilmiş dosya yazmadan parçalı kasaları sanal olarak doğrudan okur.
- **Başsız CLI (`rpm-encrypter-cli`):** Komut satırından parola argümanı geçmeden betiklenebilir şifreleme, çözme, inceleme, anahtar değiştirme, parola üretimi ve Windows kabuk entegrasyonu.
- **Konteyner Dolgusu (Padding) ve Gizli Kasa (Makul İnkâr Edilebilirlik):** Sabit MiB konteyner boyutlarıyla gerçek içerik boyutunu `OsRng` rastgele baytlarıyla gizleyin (`--container-mb` veya GUI **Sabit kasa boyutu**) ve isteğe bağlı olarak bağımsız kimlik bilgileriyle ayırt edilemeyen ikinci bir gizli bölme (`--hidden` veya GUI **Gizli kasa**) gömün.
- **İsteğe Bağlı Stealth Modu (Şifreli Başlık):** Düz metin `RPMV` başlığı olmadan dış parola/kurtarma slotlarını ve parça çerçevelerini şifreleyerek (`--stealth` veya GUI **Şifrele → Seçenekler**), sabit OWASP Argon2id profili (`64 MiB / 3 / 4`) ile dosyanın uzantısından bağımsız biçimde rastgele baytlardan ayırt edilemez görünmesini sağlayın.
- **İsteğe Bağlı Reed-Solomon Bit-Rot Koruması ve Onarımı:** ~%7 serpiştirilmiş `RS(255, 239)` paritesi (`--reed-solomon` veya GUI **Şifrele → Seçenekler**; Stealth ile karşılıklı dışlayıcıdır) ekleyerek her `16.320` baytlık blokta `512` ardışık bozuk bayta (bir disk sektörüne) kadar sessiz disk hasarını tolere edip şeffaf biçimde onarın; CLI `repair` veya GUI **Kasa → İncele → Diğer işlemler (⋯)** ile parolasız atomik onarım yapın.
- **Yalnızca Başlıktan Kasa Karşılaştırma (Kasa ↔ Kasa ve Kasa ↔ Yerel Klasör):** İki kasanın doğrulanmış dosya listelerini — ya da bir kasayı doğrudan diskteki canlı klasörle (`diff ./arsiv.vault ./klasor`, isteğe bağlı `--ignore-mtime`) — veri parçalarını çözmeden GUI **Araçlar → Kasa karşılaştırma** veya CLI `diff` üzerinden karşılaştırın.
- **Soğuk Depolama Sağlık Tarayıcısı (`audit`):** `.vault` ve parçalı `.vault.NNN` kasalarını (ve `--all-files` ile yeniden adlandırılmış Stealth kasaları) CLI `audit` veya GUI **Araçlar → Klasör denetimi** ile özyinelemeli tarayarak eksik parçaları, yarım kalan bölme günlüklerini, başlık bozulmalarını ve Reed-Solomon bit-rot hasarını tespit edin; isteğe bağlı güvenli yerinde atomik RS onarımı (`--auto-repair`) ve onarım sonrası doğrulama yapın.
- **Windows Kabuk Entegrasyonu (Kullanıcı Kapsamlı HKCU):** Yönetici hakları gerektirmeden isteğe bağlı sağ tık **"Encrypt with RPM Encrypter"** menüsü ve `.vault` çift tık açılışı.

## Derleme ve Çalıştırma (Saf Rust)

Önkoşullar: Rust kararlı araç zinciri (`rustc` + `cargo`). Linux üzerinde GTK3/X11/OpenGL geliştirme paketlerini (`libgtk-3-dev`, `libxcb-*`, `libxkbcommon-dev`, `libxkbcommon-x11-0`, `libgl1-mesa-dev`) kurun.

```bash
# Testleri ve lint denetimlerini çalıştır
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Yerel masaüstü arayüzünü başlat
cargo run --release -p rpm-gui

# Veya target/release/ altında sürüm ikililerini derle
cargo build --release --workspace
```

### Windows sürümünü yerelde paketleme

Proje kökünden PowerShell’de paketleme betiğini çalıştırın. Workspace sürümünü kullanır ve taşınabilir ZIP ile `SHA256SUMS.txt` dosyasını `dist/` dizinine yazar:

```powershell
.\scripts\package-release.ps1
```

### CLI Kullanımı

Parolalar hiçbir zaman CLI bayrağı olarak kabul edilmez; bunun yerine güvenli etkileşimli istemler veya `--password-stdin` / `--recovery-stdin` kullanılır:

```bash
cargo run -p rpm-cli -- encrypt ./klasor --keyfile ./anahtar.key --recovery-sheet kurtarma-karti.html --recovery-sheet-lang tr
cargo run -p rpm-cli -- encrypt ./klasor --reed-solomon --threads 4
cargo run -p rpm-cli -- encrypt ./klasor --split-mb 4000
cargo run -p rpm-cli -- encrypt ./klasor --stealth --container-mb 50
cargo run -p rpm-cli -- encrypt ./sahte --container-mb 50 --hidden ./gizli --hidden-keyfile ./gizli.key
cargo run -p rpm-cli -- recovery-sheet -o kurtarma-karti.html --vault-name klasor.vault --lang tr
cargo run -p rpm-cli -- recovery-shares split --threshold 2 --shares 3 --sheet-dir ./paylar --lang tr
cargo run -p rpm-cli -- recovery-shares combine
cargo run -p rpm-cli -- split ./klasor.vault --part-mb 100
cargo run -p rpm-cli -- join ./klasor.vault.001 -o ./klasor.birlesik.vault
cargo run -p rpm-cli -- repair ./klasor.vault --threads 4
cargo run -p rpm-cli -- audit ./soguk-arsiv --auto-repair --threads 4
cargo run -p rpm-cli -- encrypt ./klasor --exclude-dev-junk --exclude "*.log"
cargo run -p rpm-cli -- update ./klasor.vault --add ./yeni.pdf --remove "*.tmp" --threads 4
cargo run -p rpm-cli -- update ./klasor.vault --sync ./klasor --dry-run
cargo run -p rpm-cli -- cat ./klasor.vault klasor/notlar.txt
cargo run -p rpm-cli -- decrypt ./klasor.vault --keyfile ./anahtar.key -o ./cozulen --threads 4
cargo run -p rpm-cli -- inspect ./klasor.vault --integrity-only --json --threads 4
cargo run -p rpm-cli -- diff ./kasa-a.vault ./kasa-b.vault --threads 4
cargo run -p rpm-cli -- diff ./kasa-a.vault ./yerel-klasor --ignore-mtime --exclude-dev-junk
cargo run -p rpm-cli -- rekey ./klasor.vault --keyfile ./anahtar.key
cargo run -p rpm-cli -- rekey ./klasor.vault --keyfile ./anahtar.key --full
cargo run -p rpm-cli -- bench-kdf --target-ms 1000
cargo run -p rpm-cli -- keyfile -o ./anahtar.key --bytes 4096
cargo run -p rpm-cli -- password --length 24
cargo run -p rpm-cli -- password --diceware --words 6
cargo run -p rpm-cli -- shell-integration install   # Yalnızca Windows HKCU
```

Tek bir kasadan yalnızca seçili girdileri çıkarmak için `inspect` çıktısındaki yolları kullanın. Her dosya veya klasör için `--only` seçeneğini tekrarlayabilirsiniz. Bu örnek, bir dosyayı ve tüm `fotograflar` klasörünü yeni bir çıktı klasörüne çıkarır:

```bash
cargo run -p rpm-cli -- inspect ./klasor.vault --keyfile ./anahtar.key
mkdir ./secili
cargo run -p rpm-cli -- decrypt ./klasor.vault --keyfile ./anahtar.key -o ./secili --only klasor/notlar.txt --only klasor/fotograflar
```

## Mimari ve Güvenlik

- Mimari genel bakışı ve ikili format düzenleri: [ARCHITECTURE.tr.md](ARCHITECTURE.tr.md) ([English](ARCHITECTURE.md))
- Taviz verilemez tasarım değişmezleri: [docs/DESIGN_INVARIANTS.tr.md](docs/DESIGN_INVARIANTS.tr.md) ([English](docs/DESIGN_INVARIANTS.md))
- Tehdit modeli, takas/işletim sistemi sınırları ve SSD silme uyarıları: [SECURITY.tr.md](SECURITY.tr.md) ([English](SECURITY.md))
- Dört paketi kapsayan kombinasyonel geçerli özellik test kiti: [docs/TEST_KIT.tr.md](docs/TEST_KIT.tr.md) ([English](docs/TEST_KIT.md))

## Lisans

Bu proje tercihinize göre aşağıdaki iki lisanstan biri altında çift lisanslıdır (`MIT OR Apache-2.0`):

- MIT Lisansı ([LICENSE-MIT](LICENSE-MIT))
- Apache Lisansı, Sürüm 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
