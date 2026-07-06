# SecureQR - Güvenli QR Kod ile Kimlik Doğrulama Sistemi

Bu proje, yüksek güvenlik standartlarına sahip, zaman kısıtlamalı ve tek kullanımlık (Replay Attack korumalı) QR kodları aracılığıyla kimlik doğrulama işlemi gerçekleştiren bir sistemdir.

## 🌟 Özellikler

- **Dinamik QR Kod Üretimi:** Belirli bir süre (TTL) geçerli olan QR kodlar oluşturulur.
- **Tek Kullanımlık (Replay Attack Koruması):** Bir QR kod okutulup doğrulandığında "kullanıldı" (blacklisted) olarak işaretlenir. Aynı QR kod ikinci kez kullanılamaz.
- **Güvenli Token Yapısı:** QR kodların içinde kesinlikle düz metin (plain text) olarak kullanıcı bilgisi bulunmaz. Kullanıcı kimlikleri HMAC-SHA256 ve SHA-256 ile şifrelenir/imzalanır.
- **Gelişmiş Denetim Kayıtları (Audit Log):** Sistemdeki tüm token üretim ve doğrulama denemeleri, saldırı girişimleri dahil olmak üzere anlık olarak kaydedilir ve izlenebilir.
- **Test Senaryoları Arayüzü:** Sistem açıklarını denemek ve güvenlik önlemlerinin çalıştığını kanıtlamak için entegre test paneli.

## 🛡️ Güvenlik Katmanları

Sistem 4 temel güvenlik katmanı üzerine kuruludur:

1. **İmza Doğrulama (HMAC-SHA256):** Token'ların sunucu dışında değiştirilmediğini garanti eder (Tampering Protection).
2. **Kullanıcı Verisi Gizliliği (SHA-256):** QR kod decode edilse dahi içerisinde sadece anlamsız bir hash bulunur. Gerçek kullanıcı ID'si maskelenmiştir.
3. **Zaman Aşımı (Time-To-Live / Expire):** Her token'ın sınırlı bir ömrü vardır (Örn: 120 saniye). Süresi dolan token'lar otomatik olarak reddedilir.
4. **Tekrar Oynatma Koruması (Replay Guard / JTI Blacklist):** Her token benzersiz bir ID'ye (JTI) sahiptir. Kullanılan JTI'lar kara listeye alınarak çalınan/kopyalanan QR kodların tekrar kullanılması engellenir.

## 💻 Teknolojiler

- **Backend:** Python, Flask
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **Kriptografi:** hashlib (SHA-256), hmac (HMAC-SHA256)
- **Kütüphaneler:** qrcode, PyJWT (opsiyonel benzeri işlevler), pytest (testler için)

## 🚀 Kurulum ve Çalıştırma

Projeyi yerel bilgisayarınızda çalıştırmak için aşağıdaki adımları izleyebilirsiniz:

1. **Depoyu klonlayın:**
   ```bash
   git clone https://github.com/SelamiKolcu10/SecureQR.git
   cd SecureQR
   ```

2. **Gereksinimleri yükleyin:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Uygulamayı başlatın:**
   ```bash
   python app.py
   ```

4. **Web Arayüzüne Erişin:**
   Tarayıcınızda `http://localhost:5000` adresine gidin.

## 📡 API Uç Noktaları (Endpoints)

- `POST /api/generate`: Belirtilen kullanıcı için yeni bir QR token üretir.
- `POST /api/verify`: Okutulan QR token'ın geçerliliğini doğrular.
- `GET /api/users`: Sistemde kayıtlı demo kullanıcıları listeler.
- `GET /api/log`: Sistem denetim kayıtlarını (audit log) getirir.
- `GET /api/status`: Sistem ve güvenlik bileşenlerinin anlık durumunu döndürür.
- `POST /api/test/run`: Sistemdeki güvenlik senaryolarını otomatik test eder.

## 📸 Ekran Görüntüleri

Projenin web arayüzüne ve çeşitli test senaryolarının (Süresi Dolmuş QR, Tekrar Oynatma Saldırısı vb.) sonuçlarına ait görseller `ekran_goruntuleri/` klasöründe yer almaktadır.

---
*Bu proje, Veri Güvenliği (Data Security) kapsamında geliştirilmiştir.*
