# PHP 8 Secure Panel Starter (PDO · KVKK · RBAC)

[![CI](https://github.com/emirhandemir0/php-secure-panel-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/emirhandemir0/php-secure-panel-starter/actions/workflows/ci.yml)

Framework bağımlılığı olmadan **PHP 8 + PDO (MySQL / SQLite)** ile geliştirilmiş; **onay bekleyen aday kayıt akışı**, **KVKK onay kaydı (IP + zaman damgası)**, **bcrypt parola özetleme**, **CSRF/XSS koruması** ve **rol tabanlı erişim kontrolünü (RBAC)** gösteren temiz güvenlik şablonu.

---

## Güvenlik ve Onay Akışı

```mermaid
flowchart LR
    REG["Aday Kaydı\n(KVKK Onayı + IP Log)"] -->|status = pending| WAIT["Yönetici Onayı Bekler\n(Giriş Kapalı)"]
    WAIT -->|approveCandidate| ACT["status = active\n(Bcrypt Şifre Atanır)"]
    ACT -->|CSRF + session_regenerate_id| PANEL["Rol Tabanlı Panel Erişimi"]
```

---

## Özellikler

| Modül | Uygulanan Güvenlik Önlemi |
|---|---|
| Veritabanı (`src/Database.php`) | PDO `ATTR_EMULATE_PREPARES => false`, tüm sorgularda prepared statements, SQLite & MySQL uyumu |
| Parola & Oturum (`src/Security.php`) | `PASSWORD_BCRYPT`, `HttpOnly` + `SameSite=Lax` + otomatik `Secure` çerez ayarları |
| Form & Çıktı | 32-byte `random_bytes` CSRF jetonu (`hash_equals`), `htmlspecialchars` XSS kaçışı |
| Dosya Yükleme | Beyaz liste uzantı ve maksimum boyut kontrolü (`.php` vb. engelli) |
| Testler (`tests/run_tests.php`) | SQLite `:memory:` üzerinde uçtan uca kayıt, onay, rol koruması ve güvenlik testleri |

---

## Yerel Çalıştırma (PHP 8.1+ / XAMPP)

```bash
# Testleri çalıştır:
php tests/run_tests.php

# Yerel geliştirme sunucusunu başlat:
php -S localhost:8080 -t public
```

---

## Lisans

MIT — [Emirhan Demir](https://github.com/emirhandemir0)
