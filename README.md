# Kali WebSec Studio

**Yetkili web güvenlik değerlendirme paneli** — PyQt6 tabanlı, salt-okunur (non-destructive), HTML raporlu, Kali araçlarıyla entegre.

> ⚠️ **Yasal Uyarı:** Bu araç yalnızca **sahibi olduğunuz veya yazılı değerlendirme yetkiniz bulunan** hedeflerde kullanılmak üzere hazırlanmıştır. İzinsiz sistemlere uygulamak yasa dışıdır. Panel parola denemesi, kaba kuvvet, form/login POST'u veya exploit yapmaz; tüm dış istekler GET/HEAD ve tek bir `xmlrpc.php` `system.listMethods` POST'udur.

## Özellikler

- **HTTP analizi:** durum kodu, yönlendirme zinciri, yanıt süresi, yanıt başlıkları
- **Güvenlik başlıkları denetimi:** HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy + eksikler için hazır sunucu başlıkları
- **Bilgi ifşası:** `Server`, `X-Powered-By`, `generator` meta, WordPress tema/eklenti izleri
- **TLS:** sertifika konusu/veren/SAN, kalan gün, protokol sürümü
- **Gizli dosya kontrolleri:** `.env`, `.git/config`, `wp-config.php.bak`, `wp-config.php~`, `debug.log`, `.htaccess` (soft-404 tabanlı imza doğrulaması ile)
- **WordPress bulguları:**
  - **F-01** kullanıcı adı ifşası (`/wp-json/wp/v2/users`, `?rest_route=/wp/v2/users`, `?author=1`)
  - **F-02** `xmlrpc.php` aktifliği (`system.listMethods`, `system.multicall` ve `pingback.ping` varlığı)
  - REST API namespace/route ifşası
  - `wp-login.php` ve kullanıcı kaydı durumu
  - Yedek klasörü (`/wp-content/ai1wm-backups/`) erişimi
- **Diğer:** CORS yapılandırması, çerez bayrakları (Secure/HttpOnly/SameSite), `robots.txt`, `security.txt`, SPF/DMARC (dig)
- **Kali araç entegrasyonu (isteğe bağlı, süre sınırlı):** `whatweb -a 1`, `sslscan`, `nmap -Pn -sV -p 80,443`
- **Raporlama:** Her tarama sonunda masaüstüne HTML rapor (`Guvenlik-Raporu-<host>-<tarih>.html`) yazar; panelden açılabilir.
- **Arayüz:** PyQt6 koyu tema, bulgu tablosu, kanıt/öneri detayı, canlı olay günlüğü, yetki onay kutusu.

## Gereksinimler

- Python 3.10+
- `PyQt6`, `requests`
- İsteğe bağlı Kali araçları: `whatweb`, `sslscan`, `nmap`, `dig`

Kurulum (Kali/Debian):

```bash
sudo apt install python3-pyqt6 python3-requests whatweb sslscan nmap dnsutils
```

## Kullanım

```bash
# GUI
python3 websec_studio.py

# CLI (rapor üretmek için)
python3 websec_studio.py --scan https://ornek.com --html rapor.html
```

Masaüstü kısayolu için `kali-websec-studio.desktop` dosyasını panel ile aynı klasöre koyup çalıştırılabilir yapın:

```bash
chmod +x kali-websec-studio.desktop
gio set kali-websec-studio.desktop metadata::trusted true
```

## Ekran / Akış

1. Yetki onay kutusunu işaretleyin.
2. Hedef URL'yi girin ve **Taramayı Başlat**'a basın.
3. Bulgular tabloda önem sırasına göre listelenir; satıra tıklayınca kanıt ve öneri görünür.
4. Tarama bitince rapor otomatik kaydedilir; **Raporu Aç** ile tarayıcıda görüntüleyin.

## Kapsam ve Sınırlar

- Salt-okunur / non-destructive: parola denemesi, kaba kuvvet, kelime listesi, exploit, login form POST'u, pingback tetikleme **yoktur**.
- İstekler arasında kısa gecikme uygulanır; hedefi yormamak için tasarlanmıştır.
- Bulgular anlık yanıtlara dayanır; yapılandırma değişebilir. CVE doğrulaması için WPScan/Patchstack gibi araçlarla ayrıca kontrol önerilir.

## Lisans

MIT — bkz. [LICENSE](LICENSE)
