---
title: "Parola Yöneticileri: Güvenlik Önlemleri, Şifreleme Mimarileri ve Akademik Referans Rehberi"
language: tr
date: 2026-12-31
purpose: "Öğretim, mimari inceleme, AI/ekip eğitimi ve kriptografik güvenlik denetimi için kalıcı referans dokümanı"
verification_scope: "Resmi üretici dokümanları, OWASP standardı, USENIX/Üniversite tez ve makaleleri ile çapraz doğrulanmış teknik özet"
---

# Parola Yöneticileri: Güvenlik ve Şifreleme Rehberi

Bu doküman, popüler parola yöneticilerinin (Bitwarden, 1Password, Proton Pass, KeePass, Dashlane, Keeper Security) şifreleme mantığını, anahtar hiyerarşisini, güvenlik standartlarını ve akademik literatürdeki temel bulguları **sonradan öğretmek ve mimari değerlendirmede kullanmak** amacıyla derlenmiştir.

> [!NOTE]
> Bu belgede yalnızca tarayıcı oturumunda doğrulanan resmi kaynaklar ve web aramasıyla çapraz doğrulanan akademik çalışmalar yer alır. Doğrulanamayan/engellenen kaynaklar **Bölüm 9**'da açıkça ayrılmıştır.

---

## 1. Hızlı Öğrenme Sözlüğü (Temel Kavramlar)

| Kavram | Kısa Tanım | Neden Kritik? |
| :--- | :--- | :--- |
| **AEAD** (*Authenticated Encryption with Associated Data*) | Hem gizlilik hem bütünlük/doğrulama sağlayan şifreleme modu (ör. `AES-256-GCM`, `XAES-GCM`, `ChaCha20-Poly1305`). | Saldırganın şifreli veriyi (ciphertext) fark edilmeden değiştirmesini engeller. |
| **Encrypt-then-MAC** | Önce şifreleme yapıp ardından şifreli metin üzerine MAC (ör. `HMAC-SHA-256`) hesaplama yöntemi. | `CBC` gibi tek başına doğrulama sağlamayan modlarda bütünlük garantisi verir. |
| **KDF** (*Key Derivation Function*) | İnsan tarafından hatırlanabilir ana parolayı kriptografik anahtara dönüştüren kasıtlı olarak yavaş fonksiyon (`Argon2id`, `Argon2d`, `PBKDF2`, `scrypt`). | Kasa sızıntısı durumunda çevrimdışı kaba kuvvet (offline brute-force) maliyetini yükseltir. |
| **Memory-Hard KDF** | Hem CPU zamanı hem yüksek RAM gerektiren KDF (`Argon2id`, `Argon2d`, `scrypt`). | GPU/ASIC donanımlarla paralel parola kırmayı pahalı hâle getirir. |
| **Zero-Knowledge Architecture** | Hizmet sağlayıcının ana parolayı ve düz metin kasa verisini teknik olarak göremediği istemci taraflı şifreleme tasarımı. | Pazarlama terimi olarak sık kullanılır; akademik literatür *kötü niyetli sunucu* modelinde protokol açıklarına dikkat çeker. |
| **Envelope Encryption / Key Wrapping** | Verinin tekil veri anahtarıyla (ör. Item/Record Key), o anahtarın ise üst anahtarla (Vault/Data Key) şifrelenmesi. | Anahtar rotasyonunu, tekil öğe paylaşımını ve en az ayrıcalık ilkesini kolaylaştırır. |
| **2SKD** (*Two-Secret Key Derivation*) | Kasa anahtarının yalnızca paroladan değil, `Parola + Yüksek Entropili Yerel Secret Key` birleşiminden türetilmesi. | Zayıf parola seçilse bile sunucudaki şifreli kasanın çevrimdışı kırılmasını pratikte engeller. |
| **SRP** (*Secure Remote Password*) | Parolayı veya parola eşdeğerini ağda göndermeden kimlik doğrulama sağlayan protokol. | Dinleme ve pasif sunucu sızıntılarına karşı koruma sağlar. |
| **Salt vs. Pepper** | **Salt:** Her kayda özel, rastgele, veriyle birlikte saklanan değer. **Pepper:** Veritabanından ayrı (HSM/KMS/TEE içinde) tutulan gizli anahtar. | Salt rainbow table saldırısını; pepper ise salt/hash veritabanı çalındığında çevrimdışı kırmayı zorlaştırır. |
| **Metadata Exposure** | Parola şifreli olsa bile URL, kullanıcı adı, not, etiket veya şirket adlarının düz metin saklanması. | Kasası kırılmamış kullanıcıların bile hedefli oltalama (spear-phishing) saldırısına uğramasına neden olur. |
| **Key Escrow & Recovery** | Unutulan parolayı kurtarmak için sunucu/yönetici tarafında tutulan veya türetilebilen anahtar kurtarma mekanizmaları. | Kullanılabilirlik sağlarken "zero-knowledge" sınırını gevşetebilir; dikkatli tasarlanmazsa saldırı yüzeyi açar. |
| **Downgrade Attack** | İstemciyi daha zayıf/eski şifreleme sürümüne geri düşmeye zorlayan saldırı. | Eski kripto desteğinin uzun süre açık bırakılması modern korumaları etkisizleştirebilir. |
| **Post-Quantum Crypto (PQC)** | Kuantum bilgisayarlara dayanıklı algoritmalar: imza için `ML-DSA-44` (FIPS 204), anahtar kapsülleme için `ML-KEM`. | "Şimdi topla, sonra çöz" (*harvest now, decrypt later*) tehdidine karşı savunma sağlar. |

---

## 2. Tipik Zero-Knowledge Anahtar Hiyerarşisi

Modern parola yöneticilerinin büyük çoğunluğu aşağıdaki çok katmanlı yapıyı kullanır:

```mermaid
flowchart TD
    A["Ana Parola (Kullanici)"] --> KDF["KDF (Argon2id / PBKDF2-HMAC-SHA256)"]
    S["Opsiyonel 2. Sir (128-bit Secret Key / Key File)"] --> COMB["Anahtar Birlestirme (HKDF / XOR / SHA-256)"]
    KDF --> COMB
    COMB --> MK["Master Key / Account Unlock Key"]
    MK --> UK["Kullanici Simetrik Anahtari & Ozel Anahtar (RSA/ECC/OpenPGP)"]
    UK --> VK["Kasa / Klasor Anahtari (Vault / Org Key)"]
    VK --> IK["Oge / Kayit Anahtari (Item / Record Key)"]
    IK --> DATA["Sifreli Veri (Parola, URL, Not, TOTP, Ekler)"]
    MK -.-> AUTH["Ayri Salt ile Auth Verifier / SRP-x (Agda Parola Gitmez)"]
```

**Öğretim Notu:**
1. **Şifreleme anahtarı** ile **kimlik doğrulama sırrı** mutlaka birbirinden ayrılmalıdır (ayrı salt / ayrı türetme adımı).
2. **Öğe bazlı anahtar (Item/Record Key)** kullanıldığında bir öğeyi paylaşmak tüm kasayı açmayı gerektirmez.
3. **Asimetrik anahtar çifti** (RSA-OAEP, ECC, Curve25519/OpenPGP) paylaşılan kasaların anahtarlarını alıcıya güvenle sarmalamak (key wrapping) için kullanılır.

---

## 3. Uygulama Bazlı Karşılaştırma Tablosu

| Uygulama | Kasa Şifreleme | KDF & Varsayılan Parametreler | Anahtar Hiyerarşisi | Metadata (URL vb.) | Asimetrik / Paylaşım / PQC | Kimlik Doğrulama & Denetim |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Bitwarden** | v1 (Kasım 2026 öncesi): `AES-256-CBC` + `HMAC` (iki 256-bit alt anahtar)<br>v2 (Kasım 2026+): `XAES-GCM` (256-bit) | `PBKDF2-HMAC-SHA256`: **600.000** iterasyon (auth hash için toplam 700.000)<br>`Argon2id`: **32 MiB**, `t=6`, `p=4` | Ana Parola → KDF → Master Key → User Symmetric Key → Öğe/ek bazlı anahtar | Kurum/hesap yapısında büyük ölçüde şifreli | `RSA-OAEP`; v2'de kuantum sonrası imza için `ML-DSA-44` (FIPS 204) | Passkey (WebAuthn PRF), Device Login, SSO Trusted Devices; açık kaynak, ISO 27001, SOC 2 Type II / SOC 3 |
| **1Password** | `AES-256-GCM` (256-bit) | **2SKD**: `PBKDF2-HMAC-SHA256` (**650.000**, NFKD Unicode, HKDF salt) **XOR** **128-bit Secret Key** (HKDF) | Parola + Secret Key → `AUK` → Kasa Anahtarı → Öğe özet/detay şifreleme | `enc_overview` (başlık, URL, etiket) ve `enc_details` ayrı şifrelenir | `RSA-OAEP` (2048-bit) + `ECDSA P-256` | **SRP**; SOC 2 Type II, ISO 27001 / 27017 / 27018 / 27701 |
| **Proton Pass** | `AES-256-GCM` | `bcrypt` (kullanıcı anahtarını korumak için) | Kullanıcı Anahtarı (OpenPGP / Curve25519) → 32-byte Kasa Anahtarı → 32-byte Öğe Anahtarı | **Tam şifreleme** (URL, kullanıcı adı, TOTP, not, alias) | Adres Anahtarı ile şifreleme + gönderen imza doğrulama | Güçlendirilmiş **SRP**; açık kaynak istemciler, Cure53 denetimi (2023) |
| **KeePass (KDBX 4)** | `AES-256-CBC` veya `ChaCha20` (256-bit) + `HMAC-SHA-256` | `Argon2d` (yerel öneri) / `Argon2id` (≥1 sn gecikme kalibrasyonu) veya `AES-KDF` | Parola + opsiyonel Key File / donanım anahtarı / Windows hesabı → SHA-256 → KDF | **Tam dosya şifreleme** (her kayıtta yeni rastgele IV) | Dahili bulut senkronizasyonu yok (yerel dosya) | RAM'de DPAPI / ChaCha20 şifreleme, Secure Desktop, Auto-Type Obfuscation |
| **Dashlane** | `AES-256-CBC-HMAC` | `Argon2d`: **32 MB**, `t=3`, `p=2` | Kasa şifreleme ve cihaz auth sırları ayrı (40-byte cihaz anahtarı) | Şifreli kasa ve denetim logları | Cihaz doğrulama ve kurumsal paylaşım | AWS Nitro Enclaves (Confidential SSO/SCIM) |
| **Keeper Security** | `AES-256-GCM` (kayıt başına 256-bit Record Key) | `PBKDF2`: **1.000.000** tur (ayrı `PBKDF2` + `HMAC_SHA256` auth token) | Master Password Key → Data Key / Shared Folder Key → Record Key | Tüm kayıt alanları ve ekler şifreli | **ECC**; iletimde TLS Key Pinning + `ECIES` + `ML-KEM` | FIPS 140-3, FedRAMP High, ISO 27001 / 27017 / 27018, SOC 2 |

---

## 4. Üretici Bazlı Detaylı Mimariler

### 4.1 Bitwarden
- **Resmi Kaynaklar:** [Security White Paper](https://bitwarden.com/help/bitwarden-security-white-paper/), [KDF Algorithms](https://bitwarden.com/help/kdf-algorithms/)
- **Güçlü Yönler:**
  - Kasım 2026 itibarıyla yeni hesaplarda v2 şifreleme: `XAES-GCM` + `ML-DSA-44` kuantum sonrası imza.
  - `Argon2id` (32 MiB, `t=6`, `p=4`, BLAKE2b ön-salt) veya FIPS uyumlu `PBKDF2-HMAC-SHA256` (600.000 iterasyon) seçeneği.
  - Öğe ve dosya eki başına ayrı simetrik anahtar; kilitlenme sonrası bellek temizliği.
  - Passkey ile girişte WebAuthn PRF uzantısıyla anahtar sarmalama; Device Login için geçici RSA anahtar çifti.
  - Açık kaynak istemci/sunucu ekosistemi, yıllık bağımsız denetimler, ISO 27001 ve SOC 2 Type II / SOC 3.

### 4.2 1Password
- **Resmi Kaynaklar:** [1Password Security](https://1password.com/security), [Security Overview](https://support.1password.com/1password-security/), [Authentication & Encryption](https://support.1password.com/authentication-encryption/)
- **Güçlü Yönler:**
  - **2SKD (İki Sırlı Anahtar Türetme):** Kullanıcının ana parolası tek başına yeterli değildir; yerel üretilen 128-bit `Secret Key` olmadan şifreli kasa çözülemez.
  - Parola normalizasyonu (`Unicode NFKD` + whitespace temizleme) ile platformlar arası tutarlı türetme.
  - **SRP** protokolü sayesinde parola eşdeğeri ağ üzerinden aktarılmaz.
  - `enc_overview` (başlık, URL, etiket) ve `enc_details` (parola, not) ayrı şifrelenerek hem gizlilik hem UI hızı dengelenir.
- **Kendi Dokümanında Belirtilen Sınır:**
  - Web istemcisi uçtan uca şifrelemesi, tarayıcıya servis edilen JavaScript kodunun bütünlüğü açısından TLS ve sunucu güvenliğine bağımlıdır.

### 4.3 Proton Pass
- **Resmi Kaynaklar:** [Proton Pass Security Model](https://proton.me/blog/proton-pass-security-model), [Pass Security](https://proton.me/pass/security)
- **Güçlü Yönler:**
  - **Tam Metadata Şifrelemesi:** URL, kullanıcı adı, TOTP sırrı, not ve alias bilgileri dahil tüm alanlar `AES-256-GCM` ile şifrelenir.
  - 32-byte Kasa Anahtarı + 32-byte Öğe Anahtarı ile tekil öğe paylaşımında en az ayrıcalık.
  - OpenPGP/Curve25519 adres anahtarlarıyla paylaşım ve gönderen imza doğrulaması (açık anahtar değiştirme / MITM riskine karşı).
  - Güçlendirilmiş SRP, açık kaynak istemciler ve Cure53 (Mayıs–Haziran 2023) bağımsız denetimi.

### 4.4 KeePass (KDBX 4)
- **Resmi Kaynaklar:** [KeePass Security](https://keepass.info/help/base/security.html)
- **Güçlü Yönler:**
  - Yerel dosya modeli: uzak sunucu/bulut saldırı yüzeyi varsayılan olarak yoktur.
  - Her kaydetmede yeni rastgele IV; `AES-256-CBC` veya `ChaCha20` + `HMAC-SHA-256` (Encrypt-then-MAC).
  - Birleşik anahtar bileşenleri: ana parola + key file + Windows hesabı / donanım anahtarı.
  - RAM'de Windows DPAPI (`CryptProtectMemory` / `ProtectedMemory`) veya Unix'te ChaCha20 ile bellek koruması, Secure Desktop ve Auto-Type Obfuscation.
- **Dürüstlükle Belgelenen Sınır:**
  - Arayüzde parola gösterimi, pano (clipboard) kopyalama ve Auto-Type sırasında bellekte kısa süreli düz metin pencereleri kaçınılmazdır.

### 4.5 Dashlane
- **Resmi Kaynaklar:** [Dashlane Security](https://www.dashlane.com/security)
- **Güçlü Yönler:**
  - `AES-256-CBC-HMAC` + `Argon2d` (32 MB, `t=3`, `p=2`).
  - Kasa şifreleme sırrı ile cihaz kimlik doğrulama sırrının ayrılması (her yeni cihaz için 40-byte cihaz anahtarı).
  - Kurumsal SSO ve SCIM provizyonlama için donanım izolasyonlu **AWS Nitro Enclaves** kullanımı.

### 4.6 Keeper Security
- **Resmi Kaynaklar:** [Keeper Encryption Model](https://docs.keeper.io/enterprise-guide/keeper-encryption-model)
- **Güçlü Yönler:**
  - Kayıt başına benzersiz 256-bit `AES-GCM` Record Key; Data Key veya Shared Folder Key ile sarmalama.
  - `PBKDF2` için **1.000.000** iterasyon ve ayrı kimlik doğrulama token türetimi.
  - İletim katmanında TLS Key Pinning'e ek olarak istemci kaynaklı 256-bit aktarım anahtarının **ECIES + ML-KEM** ile kapsüllenmesi (kuantum sonrası koruma).
  - FIPS 140-3, FedRAMP High, ISO 27001/27017/27018 ve SOC 2 uyumlulukları.

---

## 5. Güvenlik Standartları (Taban Çizgisi)

### OWASP Password Storage Cheat Sheet
- **Kaynak:** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- **Birincil Öneri:** `Argon2id` — minimum `19 MiB` RAM (`m=19456`), `t=2` iterasyon, `p=1` paralellik (veya eşdeğer maliyet profilleri: ör. `46 MiB / t=1 / p=1`).
- **Alternatif (Fallback):** `scrypt` — minimum `N=2^17` (128 MiB), `r=8`, `p=1`.
- **Legacy / FIPS-140 Uyumluluğu:**
  - `PBKDF2-HMAC-SHA256`: minimum **600.000** iterasyon.
  - `PBKDF2-HMAC-SHA512`: minimum **220.000** iterasyon.
  - `PBKDF2-HMAC-SHA1`: yalnızca eski uyumluluk için **1.400.000** iterasyon.
- **`bcrypt` Uyarıları:** Yalnızca legacy; **72-byte** girdi sınırı vardır. Naif ön-hash (`bcrypt(H(pw))`) null-byte kesme ve password shucking riskleri taşır; gerekirse tuzlu/pepper'lı HMAC + Base64 tercih edilmelidir.
- **Derinlemesine Savunma:** Her parola için benzersiz salt + ayrı HSM/vault katmanında tutulan **pepper** + algoritma/maliyet bilgisini saklayan PHC formatı (zamanla cost factor artışı için).

---

## 6. Akademik Makaleler, Tezler ve Vaka Çalışmaları

### 6.1 Scarlata, Torrisi, Backendal & Paterson (ETH Zurich / USI)
- **Başlık:** *Zero Knowledge (About) Encryption: A Comparative Security Analysis of Cloud-based Password Managers* (USENIX Security)
- **Erişim:** [zkae.io Proje Sayfası](https://zkae.io/)
- **Temel Bulgular:**
  - "Zero-Knowledge Encryption" kavramı resmi bir kriptografik standart değil, pazarlama terimidir.
  - Bitwarden, LastPass, Dashlane ve 1Password **tamamen kötü niyetli / ele geçirilmiş sunucu (malicious server)** modeli altında incelenmiştir.
  - Şifreleme algoritmalarının (ör. AES) kırılmasından ziyade, **protokol ve ürün özellikleri** (hesap kurtarma / key escrow, öğe düzeyi bütünlük/doğrulama eksiklikleri, paylaşım tasarımı, eski sürüme geri düşüş / downgrade) çok sayıda sömürü yolu (exploit path) üretmiştir.
  - **Önemli Sonuç:** Araştırmacılar parola yöneticilerinin kullanımına devam edilmesini açıkça önerir; analiz aktif sunucu ele geçirilmesini varsayar ve üreticiler bildirimler sonrası yama/mimari yanıtlar yayımlamıştır.

### 6.2 Silver, Jana, Boneh, Chen & Jackson (Stanford / CMU, 2014)
- **Başlık:** *Password Managers: Attacks and Defenses*
- **Erişim:** [USENIX Security '14](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/silver)
- **Temel Bulgular:**
  - Tarayıcı ve üçüncü parti parola yöneticilerinin **otomatik doldurma (autofill)** politikaları incelenmiştir.
  - Kullanıcı etkileşimi istemeyen (zero-click) autofill politikalarının, ağ saldırganı veya güvenilmeyen gömülü bağlamlar tarafından birden fazla parolanın sessizce çekilmesine izin verdiğini göstermiştir.
  - Çözüm: açık kullanıcı etkileşimi (user gesture) ve sıkı origin doğrulama.

### 6.3 Ali Cherry, Konstantinos Barmpis & Siamak F. Shahandashti (University of York, 2024 MSc Tezi)
- **Başlık:** *A Secure Password Manager Governance Framework for Web User Authentication*
- **Erişim:** [White Rose eTheses](https://etheses.whiterose.ac.uk/id/eprint/35281/)
- **Temel Bulgular:**
  - Standart HTML Autofill ve Credential Management API yaklaşımlarının **front-end XSS** ve kötü amaçlı eklentilere; ağ tabanlı yaklaşımların ise **TLS Proxy-in-the-Middle** saldırılarına açık olduğunu analiz eder.
  - Alan adı eşleştirmesinin (domain-based mapping) oltalama ve yanıltıcı uygulamalarda yetersiz kaldığını savunarak **Berytus** tarayıcı-yerel yönetişim çerçevesini ve `Secret*` prototipini önerir.

### 6.4 Gentles, Fields, Goodman & Bhunia (Miami University, 2025) & LastPass 2022 Vakası
- **Başlık:** *Breaking the Vault: A Case Study of the 2022 LastPass Data Breach* (`arXiv:2502.04287`)
- **Ek Analiz:** [OZTP Advisory — LastPass Breach (2022)](https://oztp.org/advisories/lastpass-2022/)
- **Temel Bulgular:**
  - Kişisel/uzaktan çalışan mühendis cihazındaki yazılım açığından başlayan iki aşamalı tedarik zinciri/uç nokta saldırısı.
  - **Ders 1 (Çevrimdışı Kaba Kuvvet):** Şifreli yedek sızdığında sunucu taraflı rate-limit ve MFA devreden çıkar; zayıf ana parolalar çevrimdışı kırılabilir.
  - **Ders 2 (Metadata Riski):** URL, kullanıcı adı ve şirket adı gibi alanların düz metin saklanması, kasası kırılmamış kullanıcıları bile yüksek hedefli oltalamaya maruz bırakır.

### 6.5 Türkçe Lisansüstü Tez Taraması İçin Rehber
[YÖK Ulusal Tez Merkezi](https://tez.yok.gov.tr/) üzerinde en verimli sorgu kalıpları (tam metin için e-Devlet girişi gerekebilir):
- `"parola yöneticisi"` veya `"şifre yöneticisi"`
- `şifre yönetimi AND güvenlik`
- `parola yönetimi AND şifreleme`
- `bilgi güvenliği farkındalığı AND şifre`

---

## 7. Mimari Tasarım & Denetim Kontrol Listesi

Bir parola yöneticisi, gizli kasa (secret vault) veya kimlik doğrulama sistemi tasarlarken/incelerken sorulması gereken 8 temel soru:

- [ ] **KDF seçimi:** Varsayılan olarak `Argon2id` (veya FIPS gereken yerde `PBKDF2-HMAC-SHA256` ≥600.000) kullanılıyor mu? Maliyet parametreleri kayıt başında sürüm bilgisiyle saklanıyor mu?
- [ ] **Kimlik doğrulama ve şifreleme ayrımı:** Sunucuya giden auth verifier (ör. SRP-x veya ayrı salt'lı hash) ile kasayı çözen anahtar tamamen ayrılmış mı?
- [ ] **Çift sır / Pepper koruması:** Çevrimdışı kaba kuvvet riskine karşı istemci tarafında yüksek entropili `Secret Key` (2SKD) veya sunucu verifier'larında HSM/KMS korumalı `pepper` var mı?
- [ ] **AEAD ve bütünlük:** Tüm şifreleme katmanları `AES-256-GCM`, `XAES-GCM`, `ChaCha20-Poly1305` veya doğru uygulanmış Encrypt-then-MAC kullanıyor mu?
- [ ] **Tam metadata şifrelemesi:** Sadece parola değil; hedef URL/domain, başlık, kullanıcı adı, TOTP ve notlar da şifreleniyor mu?
- [ ] **En az ayrıcalık ve kurtarma (recovery) sınırı:** Öğe bazlı anahtar (envelope encryption) kullanılıyor mu? Hesap kurtarma / key escrow mekanizmaları sunucuya gereksiz yetki veriyor mu?
- [ ] **Legacy / downgrade engeli:** Eski veya zayıf kripto sürümlerine geri düşüş (downgrade) kapatılmış mı?
- [ ] **İstemci & autofill güvenliği:** Sıfır tıklama (zero-click) autofill kapalı mı? Origin/imza doğrulaması, pano temizleme ve kilitlenme sonrası bellek sıfırlama uygulanıyor mu?

---

## 8. Yeni Bir Oturumda / AI Ajanına Öğretmek İçin Hazır Prompt

Bu `.md` dosyasını ileride bir AI asistanına veya ekip arkadaşına bağlam olarak verirken şu kalıbı kullanabilirsin:

```text
Ekteki `password-manager-security-guide.md` dosyasını referans mimari ve tehdit modeli rehberi olarak kabul et.
Tasarlayacağımız/inceleyeceğimiz parola veya gizli veri kasasını (vault) aşağıdaki kriterlere göre denetle:
1. KDF algoritması ve parametre yeterliliği (OWASP tabanı)
2. Şifreleme anahtarı ile kimlik doğrulama sırrının ayrılması (2SKD / SRP / pepper)
3. AEAD bütünlüğü ve metadata (URL, kullanıcı adı, not) şifrelemesi
4. Anahtar hiyerarşisi, paylaşım ve key escrow / downgrade riskleri (ETH Zurich malicious-server tehdit modeli)
5. Autofill / origin doğrulama / bellek temizleme güvenliği (Silver et al. ve Berytus bulguları)
Doğrulanmamış kriptografik iddiaları varsayma; her bulguyu risk seviyesi ve somut düzeltme önerisiyle raporla.
```

---

## 9. Kaynak Doğrulama Durumu & Erişilemeyen Sayfalar

### Tarayıcı Oturumunda Doğrudan Gözlenen Alan Adları
- `bitwarden.com`
- `1password.com` & `support.1password.com`
- `proton.me`
- `keepass.info`
- `www.dashlane.com`
- `docs.keeper.io`
- `cheatsheetseries.owasp.org`
- `www.usenix.org`
- `oztp.org`

### Web Aramasıyla Çapraz Doğrulanan Akademik Referanslar
- `zkae.io` — Scarlata, Torrisi, Backendal & Paterson (ETH Zurich / USI)
- `etheses.whiterose.ac.uk` — Ali Cherry et al. (University of York, 2024)
- `arXiv:2502.04287` — Gentles, Fields, Goodman & Bhunia (Miami University, 2025)
- `bitwarden.com` — `XAES-GCM`, `ML-DSA-44`, `PBKDF2 600.000`, `Argon2id` doğrulaması

### Erişimi Engellenen veya Kısmen Yüklenen Sayfalar
- `arxiv.org` — Tarayıcı oturumunda engellendi (makale bilgileri web araması ve `oztp.org` üzerinden doğrulandı).
- `agilebits.github.io` — Tarayıcı oturumunda kısmen engellendi (1Password verileri ana `1password.com` ve `support.1password.com` sayfalarından doğrulandı).
- `dashlane.com/security/principles` — Yalnızca başlık/navigasyon kabuğu yüklendi (`dashlane.com/security` verileri kullanıldı).
