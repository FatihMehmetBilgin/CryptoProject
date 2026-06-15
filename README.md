# 🔒 SecureMail

SecureMail, uçtan uca şifreleme (E2EE) prensiplerine dayalı, güvenli bir yerel mesajlaşma uygulamasıdır. Kullanıcıların mesajları **AES-256-GCM** ile şifrelenirken, anahtar değişimi ve dijital imzalar için **RSA-2048** kullanılmaktadır. Uygulama, modern ve kullanıcı dostu bir masaüstü arayüzüne sahiptir.

---

## 🚀 Özellikler

* 🔐 **Uçtan Uca Şifreleme (E2EE)**
  Mesaj içerikleri yalnızca alıcı tarafından çözülebilir.

* 🔑 **Güvenli Kimlik Doğrulama**
  Kullanıcı şifreleri, rastgele salt değerleri ve **PBKDF2-HMAC-SHA256** (200.000 iterasyon) kullanılarak güvenli şekilde saklanır.

* 🛡️ **Brute-Force Koruması**
  Belirli sayıda başarısız giriş denemesinden sonra hesap geçici olarak kilitlenir.

* ✍️ **Dijital İmzalar**
  **RSA-PSS** kullanılarak gönderici doğrulanır ve mesajların inkâr edilemezliği (non-repudiation) sağlanır.

* ✅ **Bütünlük Kontrolü**
  Mesajların değiştirilmediğini doğrulamak için **SHA-256** özet algoritması kullanılır.

* 🌙 **Modern Arayüz**
  **CustomTkinter** ile geliştirilmiş karanlık tema destekli masaüstü arayüzü.

* 📊 **Şifre Gücü Kontrolü**
  Kayıt ekranında anlık parola güvenlik seviyesi değerlendirmesi yapılır.

* 🗄️ **Yerel Veritabanı**
  Kullanıcı bilgileri ve şifrelenmiş mesaj paketleri **SQLite** üzerinde saklanır.

---

## 🛠️ Kriptografik Altyapı ve Teknolojiler

| Bileşen                     | Teknoloji             |
| --------------------------- | --------------------- |
| **Programlama Dili**        | Python 3.8+           |
| **GUI Kütüphanesi**         | CustomTkinter         |
| **Kriptografi Kütüphanesi** | cryptography ≥ 42.0.0 |
| **Simetrik Şifreleme**      | AES-256-GCM           |
| **Asimetrik Şifreleme**     | RSA-2048              |
| **Anahtar Sarmalama**       | RSA-OAEP              |
| **Dijital İmza**            | RSA-PSS               |
| **Hash Algoritması**        | SHA-256               |
| **Anahtar Türetme**         | PBKDF2-HMAC-SHA256    |

---

## 📁 Proje Yapısı

```text
SecureMail/
│
├── backend/
│   ├── auth.py        # Kullanıcı kaydı, giriş ve hesap kilitleme mekanizmaları
│   ├── crypto.py      # RSA, AES-GCM ve SHA-256 işlemleri
│   ├── keystore.py    # Şifrelenmiş özel anahtar yönetimi
│   └── service.py     # Şifreli mesaj gönderme ve imza doğrulama
│
├── database/
│   ├── db.py          # SQLite veritabanı işlemleri
│   └── models.py      # Veri sınıfları
│
├── ui/
│   └── app_tk.py      # CustomTkinter tabanlı GUI
│
├── main.py            # Uygulama giriş noktası
├── requirements.txt   # Proje bağımlılıkları
└── README.md
```

---

## ⚙️ Kurulum ve Çalıştırma

### 1. Depoyu Klonlayın

```bash
git clone https://github.com/kullaniciadiniz/securemail.git
cd securemail
```

### 2. Sanal Ortam Oluşturun (Önerilir)

#### Linux / macOS

```bash
python -m venv venv
source venv/bin/activate
```

#### Windows

```bash
python -m venv venv
venv\Scripts\activate
```

### 3. Gerekli Bağımlılıkları Kurun

```bash
pip install -r requirements.txt
```

Örnek `requirements.txt`:

```text
cryptography>=42.0.0
customtkinter
```

### 4. Uygulamayı Başlatın

```bash
python main.py
```

---

## 🔒 Güvenlik Akışı

### 👤 Kullanıcı Kaydı

1. RSA-2048 açık/özel anahtar çifti oluşturulur.
2. Kullanıcının özel anahtarı parola kullanılarak şifrelenir.
3. Şifrelenmiş özel anahtar hem veritabanına hem de dosya sistemine kaydedilir.

---

### 📤 Mesaj Gönderme

1. Rastgele bir oturum anahtarı oluşturulur.
2. Mesaj içeriği **AES-256-GCM** ile şifrelenir.
3. Oturum anahtarı alıcının açık anahtarı kullanılarak **RSA-OAEP** ile şifrelenir.
4. Mesajın **SHA-256** özeti hesaplanır.
5. Gönderici, mesaj paketini kendi özel anahtarıyla **RSA-PSS** kullanarak imzalar.

---

### 📥 Mesaj Okuma

1. Alıcı, şifrelenmiş oturum anahtarını çözer.
2. AES anahtarı ile mesaj içeriğini deşifre eder.
3. GCM etiketi ve AAD doğrulanır.
4. Göndericinin dijital imzası kontrol edilir.
5. SHA-256 özeti doğrulanarak mesajın değiştirilmediği garanti edilir.

---

## 🔐 Kullanılan Kriptografik Mekanizmalar

* **AES-256-GCM**

  * Gizlilik (Confidentiality)
  * Bütünlük (Integrity)
  * Kimlik Doğrulama (Authentication)

* **RSA-OAEP**

  * Güvenli anahtar paylaşımı

* **RSA-PSS**

  * Dijital imza
  * Non-repudiation

* **SHA-256**

  * Veri bütünlüğü doğrulama

* **PBKDF2-HMAC-SHA256**

  * Parola tabanlı anahtar türetme

---

## 📌 Güvenlik Özellikleri

✔ Uçtan uca şifreleme (E2EE)

✔ AES-256-GCM ile kimliği doğrulanmış şifreleme

✔ RSA-OAEP ile güvenli anahtar paylaşımı

✔ RSA-PSS ile dijital imza desteği

✔ PBKDF2 (200.000 iterasyon) ile parola koruması

✔ Brute-force saldırılarına karşı hesap kilitleme

✔ SHA-256 ile veri bütünlüğü doğrulama

✔ SQLite tabanlı yerel veri saklama

✔ Modern ve karanlık tema destekli masaüstü arayüzü

---

## 👨‍💻 Geliştirici

**Fatih Mehmet Bilgin**

---

## 📄 Lisans

Bu proje **MIT Lisansı** altında lisanslanmıştır.

Daha fazla bilgi için:

```text
LICENSE
```

dosyasına göz atabilirsiniz.
