#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KALI WEBSEC STUDIO — Yetkili Web Güvenlik Değerlendirme Paneli (PyQt6)

Salt-okunur / non-destructive değerlendirme aracı:
  • HTTP/HTTPS durum, yönlendirme, güvenlik başlıkları, bilgi ifşası
  • TLS sertifikası ve protokol bilgisi
  • Teknoloji/WordPress tespiti (generator, tema, eklenti izleri)
  • Gizli dosya/yol kontrolleri (.env, .git/config, wp-config yedekleri…)
  • F-01 kullanıcı adı ifşası (REST + ?author=)
  • F-02 xmlrpc.php (yalnızca system.listMethods)
  • REST namespace/route ifşası, wp-login.php + kayıt durumu, yedek klasörü
  • CORS ve çerez bayrakları, SPF/DMARC (dig)
  • İsteğe bağlı Kali araçları: whatweb (-a 1), sslscan, nmap -sV (süre sınırlı)

BİLİNÇLİ OLARAK YOK: parola denemesi, brute-force, exploit, form/login POST'u.
Tek POST isteği xmlrpc system.listMethods'tir (bilgi amaçlı).
"""

import datetime
import html
import json
import os
import random
import re
import shutil
import socket
import ssl
import string
import subprocess
import sys
import time
import urllib.parse
import warnings

import requests

warnings.filterwarnings("ignore")

APP_NAME = "Kali WebSec Studio"
APP_VER = "1.0"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "WebSecStudio/1.0 (authorized-assessment)")
DESKTOP = os.path.join(os.path.expanduser("~"), "Desktop")

SEC_HEADERS = [
    ("strict-transport-security", "HSTS", "max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Content-Security-Policy",
     "default-src 'self'; object-src 'none'; frame-ancestors 'self'"),
    ("x-frame-options", "Clickjacking koruması", "SAMEORIGIN"),
    ("x-content-type-options", "MIME sniffing koruması", "nosniff"),
    ("referrer-policy", "Referrer-Policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy",
     "geolocation=(), microphone=(), camera=()"),
]

SENSITIVE_FILES = [
    (".env", "Ortam değişkenleri (.env)", ["DB_", "APP_KEY", "SECRET", "PASSWORD"], "Yüksek"),
    (".git/config", "Git yapılandırması (.git/config)", ["[core]", "[remote"], "Yüksek"),
    ("wp-config.php.bak", "wp-config yedek dosyası (.bak)", ["DB_NAME", "DB_PASSWORD"], "Kritik"),
    ("wp-config.php~", "wp-config yedek dosyası (~)", ["DB_NAME", "DB_PASSWORD"], "Kritik"),
    ("debug.log", "debug.log dosyası", ["Fatal error", "PHP Warning", "WordPress"], "Orta"),
    (".htaccess", ".htaccess dosyası", ["RewriteEngine", "RewriteRule", "Options"], "Orta"),
]

SEV_ORDER = {"Kritik": 0, "Yüksek": 1, "Orta": 2, "Düşük": 3, "Bilgi": 4, "İyi": 5}
SEV_COLOR = {
    "Kritik": "#b91c1c", "Yüksek": "#dc2626", "Orta": "#ea580c",
    "Düşük": "#ca8a04", "Bilgi": "#2563eb", "İyi": "#16a34a",
}


def now_iso():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# =====================================================================
#  SCANNER
# =====================================================================
class Scanner:
    TOTAL_STEPS = 16

    def __init__(self, target, options, log_cb, progress_cb, finding_cb, stop_cb=None):
        self.target = target.strip()
        if "://" not in self.target:
            self.target = "https://" + self.target
        self.base = self.target.rstrip("/")
        self.root = self.base + "/"
        self.host = urllib.parse.urlparse(self.base).hostname or ""
        self.scheme = urllib.parse.urlparse(self.base).scheme
        self.port = urllib.parse.urlparse(self.base).port
        self.opts = options or {}
        self.log_cb = log_cb or (lambda m: None)
        self.progress_cb = progress_cb or (lambda p: None)
        self.finding_cb = finding_cb or (lambda f: None)
        self.stop_cb = stop_cb or (lambda: False)
        self.sess = requests.Session()
        self.sess.headers.update({
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "identity",
        })
        self.step_i = 0
        self.findings = []
        self.headers_info = {}
        self.tech = {}
        self.tls = {}
        self.tools = {}
        self.meta = {}
        self._base_resp = None

    # ------------------------------------------------------------ helpers
    def log(self, msg):
        self.log_cb(msg)

    def step(self, title):
        self.step_i += 1
        pct = min(99, int(self.step_i / self.TOTAL_STEPS * 100))
        self.progress_cb(pct)
        self.log(f"[{self.step_i:02d}/{self.TOTAL_STEPS}] {title}")

    def add(self, cid, title, severity, status, summary, detail="", evidence=""):
        f = {
            "id": cid, "title": title, "severity": severity, "status": status,
            "summary": summary, "detail": detail, "evidence": evidence,
        }
        self.findings.append(f)
        self.finding_cb(f)
        return f

    def sleep(self):
        if self.stop_cb():
            raise InterruptedError("Tarama kullanıcı tarafından durduruldu")
        time.sleep(0.12)

    def req(self, url, method="GET", data=None, headers=None, allow_redirects=True,
            timeout=15, stream_limit=None):
        if self.stop_cb():
            raise InterruptedError("Tarama kullanıcı tarafından durduruldu")
        h = {}
        if headers:
            h.update(headers)
        try:
            r = self.sess.request(method, url, data=data, headers=h,
                                  allow_redirects=allow_redirects, timeout=timeout,
                                  verify=True)
            if stream_limit and len(r.content) > stream_limit:
                r._content = r.content[:stream_limit]
            self.sleep()
            return r
        except requests.RequestException as e:
            self.log(f"    ! istek hatası: {url} → {type(e).__name__}")
            self.sleep()
            return None

    def url(self, path=""):
        return urllib.parse.urljoin(self.root, path.lstrip("/"))

    # ------------------------------------------------------------ steps
    def run(self):
        started = now_iso()
        t0 = time.time()
        self.step(f"Bağlantı kuruluyor: {self.root}")
        r = self.req(self.root, timeout=20)
        if r is None:
            self.add("CONN", "Hedefe ulaşılamadı", "Bilgi", "HATA",
                     f"{self.root} adresine HTTPS/HTTP bağlantısı kurulamadı.",
                     "Hedef adresi, ağ bağlantısı ve TLS sertifikasını kontrol edin.",
                     "requests.RequestException — belirli bir HTTP yanıtı alınamadı")
            self.progress_cb(100)
            return self._report(started, time.time() - t0)

        self._base_resp = r
        self.meta = {
            "root": self.root, "final_url": r.url, "status": r.status_code,
            "redirects": [{"url": h.url, "status": h.status_code} for h in r.history],
            "elapsed_ms": int(r.elapsed.total_seconds() * 1000),
            "content_length": len(r.content),
        }
        self.headers_info = {k.lower(): v for k, v in r.headers.items()}
        body = r.text or ""
        self.log(f"    HTTP {r.status_code} · son adres: {r.url} · {len(r.content)} bayt")

        # progress steps (her biri log'lanır)
        self.step("Güvenlik başlıkları analiz ediliyor")
        self._check_headers(body)

        self.step("Bilgi ifşası başlıkları ve teknoloji kontrolü")
        self._check_info_leak(body)

        self.step("TLS sertifikası ve protokol kontrolü")
        if self.opts.get("tls", True):
            self._check_tls()

        self.step("robots.txt / security.txt / sitemap kontrolü")
        self._check_wellknown()

        if self.opts.get("sensitive", True):
            self.step("Gizli dosya kontrolleri (.env, .git, yedekler)")
            self._check_sensitive_files()
        else:
            self.step("Gizli dosya kontrolleri (devre dışı)")

        self.step("CORS ve çerez bayrakları")
        self._check_cors_cookies(r)

        self.step("WordPress tespiti ve F-01 kullanıcı adı ifşası")
        self._check_f01(body)

        self.step("F-02 xmlrpc.php aktiflik kontrolü")
        self._check_f02()

        self.step("REST API namespace / route ifşası")
        self._check_rest_root()

        self.step("wp-login.php ve kullanıcı kaydı kontrolü")
        self._check_login_register()

        self.step("Yedek klasörü erişim kontrolü")
        self._check_backup_dir()

        if self.opts.get("dns", True):
            self.step("DNS: SPF / DMARC kontrolü")
            self._check_email_dns()
        else:
            self.step("DNS kontrolleri (devre dışı)")

        if self.opts.get("tools", True):
            self.step("Kali araçları: whatweb / sslscan / nmap")
            self._run_kali_tools()
        else:
            self.step("Kali araçları (devre dışı)")

        self.step("Rapor derleniyor")
        self.progress_cb(100)
        return self._report(started, time.time() - t0)

    # ------------------------------------------------------------ checks
    def _check_headers(self, body):
        present, missing = {}, {}
        for key, label, rec in SEC_HEADERS:
            val = self.headers_info.get(key)
            if val:
                present[key] = {"label": label, "value": val}
            else:
                missing[key] = {"label": label, "recommendation": rec}
        self.meta["security_headers"] = {"present": present, "missing": missing}
        if missing:
            sev = "Düşük" if len(missing) <= 2 else "Orta"
            ev = "\n".join(f"Eksik: {k}  →  Header always set {k}: \"{v['recommendation']}\""
                           for k, v in missing.items())
            self.add("HDR", "Güvenlik başlıkları eksik", sev, "BULGU",
                     f"{len(missing)}/{len(SEC_HEADERS)} güvenlik başlığı yanıtta yok.",
                     "Clickjacking, MIME sniffing, XSS etkisi ve protokol düşürme "
                     "risklerini azaltmak için aşağıdaki başlıkları sunucu/Plesk "
                     "düzeyinde ekleyin.", ev)
        else:
            self.add("HDR", "Güvenlik başlıkları", "İyi", "TEMİZ",
                     "Tüm temel güvenlik başlıkları mevcut.", "", "")

    def _check_info_leak(self, body):
        leak_headers = {
            "server": self.headers_info.get("server"),
            "x-powered-by": self.headers_info.get("x-powered-by"),
            "x-aspnet-version": self.headers_info.get("x-aspnet-version"),
            "x-generator": self.headers_info.get("x-generator"),
            "via": self.headers_info.get("via"),
        }
        leak_headers = {k: v for k, v in leak_headers.items() if v}
        gen = None
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
        if m:
            gen = html.unescape(m.group(1))
        themes = sorted(set(re.findall(r"/wp-content/themes/([a-zA-Z0-9_.-]+)/", body)))
        plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-zA-Z0-9_.-]+)/", body)))
        self.tech = {
            "wordpress": bool(gen and "wordpress" in gen.lower()) or bool(themes) or bool(plugins),
            "generator": gen, "themes": themes[:15], "plugins": plugins[:25],
        }
        parts = []
        if leak_headers:
            parts.append("Başlıklar: " + ", ".join(f"{k}: {v}" for k, v in leak_headers.items()))
        if gen:
            parts.append(f"Generator meta: {gen}")
        if themes:
            parts.append("Tema izleri: " + ", ".join(themes[:8]))
        if plugins:
            parts.append("Eklenti izleri: " + ", ".join(plugins[:12]))
        if leak_headers or gen or themes or plugins:
            self.add("INFO", "Sürüm / teknoloji ifşası", "Düşük", "BULGU",
                     "Sunucu, CMS veya eklenti sürüm bilgisi açıklanıyor.",
                     "Generator meta'yı kaldırın, Server/X-Powered-By başlıklarını "
                     "gizleyin, eklenti/tema sürümlerini güncel tutun ve bilinen "
                     "CVE'leri WPScan/Patchstack ile doğrulayın.",
                     "\n".join(parts))
        else:
            self.add("INFO", "Sürüm / teknoloji ifşası", "İyi", "TEMİZ",
                     "Belirgin sürüm/teknoloji ifşası bulunamadı.", "", "")

    def _check_tls(self):
        if self.scheme != "https":
            self.tls = {"note": "Hedef HTTPS değil; TLS kontrolü atlandı."}
            return
        port = self.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as ss:
                    cert = ss.getpeercert()
                    ver = ss.version()
            def name(field):
                return ", ".join("=".join(x) for rdn in field for x in rdn)
            subject = name(cert.get("subject", ()))
            issuer = name(cert.get("issuer", ()))
            not_after = cert.get("notAfter", "")
            days = None
            if not_after:
                try:
                    exp = ssl.cert_time_to_seconds(not_after)
                    days = int((exp - time.time()) / 86400)
                except Exception:
                    pass
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            self.tls = {"subject": subject, "issuer": issuer, "not_after": not_after,
                        "days_left": days, "sans": sans[:10], "protocol": ver,
                        "valid": True}
            ev = (f"Konu: {subject}\nVeren: {issuer}\nBitiş: {not_after} "
                  f"({days if days is not None else '?'} gün kaldı)\nProtokol: {ver}\n"
                  f"SAN: {', '.join(sans[:8])}")
            if days is not None and days < 15:
                self.add("TLS", "TLS sertifikası", "Orta", "BULGU",
                         f"Sertifikanın süresi {days} gün içinde doluyor.", "", ev)
            else:
                self.add("TLS", "TLS sertifikası", "İyi", "TEMİZ",
                         "Sertifika geçerli ve TLS bağlantısı sağlıklı.", "", ev)
        except Exception as e:
            self.tls = {"error": f"{type(e).__name__}: {e}"}
            self.add("TLS", "TLS sertifikası", "Orta", "HATA",
                     "TLS bağlantısı doğrulanamadı.", "", self.tls["error"])

    def _check_wellknown(self):
        info = {}
        r = self.req(self.url("robots.txt"))
        if r is not None and r.status_code == 200 and len(r.content) > 0:
            lines = [l.strip() for l in r.text.splitlines() if l.strip()][:40]
            dis = [l for l in lines if l.lower().startswith("disallow")]
            info["robots"] = {"status": 200, "lines": len(lines), "disallow": dis[:15]}
            if dis:
                self.add("ROBOTS", "robots.txt yolları", "Bilgi", "BİLGİ",
                         f"robots.txt mevcut; {len(dis)} Disallow kuralı var.",
                         "Gizli yolları robots.txt ile ilan etmek saldırgana ipucu verir.",
                         "\n".join(dis[:15]))
            else:
                self.add("ROBOTS", "robots.txt", "Bilgi", "BİLGİ",
                         "robots.txt mevcut, Disallow kuralı yok.", "", "\n".join(lines[:10]))
        r2 = self.req(self.url("/.well-known/security.txt"))
        if r2 is not None and r2.status_code == 200 and "contact" in r2.text.lower():
            info["security_txt"] = r2.text[:400]
            self.add("SECTXT", "security.txt", "İyi", "TEMİZ",
                     "security.txt mevcut.", "", r2.text[:300])
        self.meta["wellknown"] = info

    def _check_sensitive_files(self):
        # soft-404 tabanı
        token = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
        base_r = self.req(self.url(f"xy-not-exist-{token}/"), timeout=10)
        base_status = base_r.status_code if base_r is not None else None
        base_len = len(base_r.content) if base_r is not None else 0

        exposed, clean = [], []
        for path, label, sigs, sev in SENSITIVE_FILES:
            r = self.req(self.url(path), timeout=10, stream_limit=65536)
            if r is None:
                clean.append((path, "istek hatası"))
                continue
            text = r.text or ""
            sig_ok = any(s in text for s in sigs)
            soft404 = (r.status_code == 200 and base_status == 200 and
                       len(r.content) == base_len and not sig_ok)
            if r.status_code == 200 and sig_ok:
                exposed.append((path, label, sev, r.status_code,
                                text[:500]))
            else:
                clean.append((path, f"HTTP {r.status_code}" + (" (soft-404)" if soft404 else "")))
        self.meta["sensitive"] = {"exposed": [e[0] for e in exposed],
                                  "clean": clean,
                                  "baseline": f"HTTP {base_status}, {base_len} bayt"}
        if exposed:
            for path, label, sev, st, snip in exposed:
                self.add(f"FILE-{path}", f"Hassas dosya erişilebilir: /{path}",
                         sev, "BULGU",
                         f"/{path} HTTP {st} ile erişilebilir ve içerik imzası "
                         f"eşleşti ({label}).",
                         "Dosyayı web kökünden kaldırın veya sunucu/.htaccess "
                         "ile erişimi engelleyin.",
                         snip)
        else:
            self.add("FILE", "Gizli dosya taraması", "İyi", "TEMİZ",
                     f"{len(SENSITIVE_FILES)} hassas yol denendi; hiçbirinde imza "
                     f"eşleşmedi.",
                     "", "\n".join(f"{p}: {s}" for p, s in clean))

    def _check_cors_cookies(self, r):
        # CORS
        origin = "https://evil-example.test"
        rc = self.req(self.root, headers={"Origin": origin})
        cors = {}
        if rc is not None:
            acao = rc.headers.get("Access-Control-Allow-Origin")
            acac = rc.headers.get("Access-Control-Allow-Credentials")
            cors = {"acao": acao, "acac": acac}
            if acao == "*" or acao == origin:
                self.add("CORS", "CORS yapılandırması", "Orta", "BULGU",
                         f"Access-Control-Allow-Origin: {acao}"
                         + (f" · Allow-Credentials: {acac}" if acac else ""),
                         "Yalnızca güvenilir kaynaklara izin verin; wildcard ve "
                         "credentials birleşimi risklidir.",
                         f"İstek Origin: {origin}\nYanıt ACAO: {acao}\nACAC: {acac}")
            else:
                self.add("CORS", "CORS yapılandırması", "İyi", "TEMİZ",
                         "Wildcard/echo CORS başlığı görülmedi.",
                         "", f"ACAO: {acao}")
        self.meta["cors"] = cors

        # çerezler
        cookies = []
        try:
            raw = r.raw.headers.getlist("Set-Cookie")
        except Exception:
            raw = []
        for c in raw:
            low = c.lower()
            cookies.append(c)
            issues = []
            if "secure" not in low:
                issues.append("Secure yok")
            if "httponly" not in low:
                issues.append("HttpOnly yok")
            if "samesite" not in low:
                issues.append("SameSite yok")
            if issues:
                name = c.split("=", 1)[0].strip()
                self.add(f"COOKIE-{name}", f"Çerez bayrakları eksik: {name}",
                         "Düşük", "BULGU",
                         f"{name} çerezinde: {', '.join(issues)}",
                         "Oturum çerezlerini Secure, HttpOnly ve SameSite=Lax/Strict "
                         "olarak ayarlayın.", c[:300])
        self.meta["cookies"] = cookies[:10]
        if not cookies:
            self.add("COOKIE", "Çerez bayrakları", "İyi", "TEMİZ",
                     "Ana sayfa yanıtında Set-Cookie başlığı yok.", "", "")

    def _check_f01(self, body):
        slugs, evidence = [], []
        # REST pretty
        for path in ("wp-json/wp/v2/users", "?rest_route=/wp/v2/users"):
            r = self.req(self.url(path))
            if r is not None and r.status_code == 200:
                try:
                    data = r.json()
                    if isinstance(data, list) and data:
                        for u in data[:20]:
                            if isinstance(u, dict):
                                s = u.get("slug")
                                if s and s not in slugs:
                                    slugs.append(s)
                                evidence.append(
                                    f"GET /{path} → HTTP 200, id={u.get('id')} "
                                    f"slug={s} name={u.get('name')}")
                except Exception:
                    pass
            elif r is not None:
                evidence.append(f"GET /{path} → HTTP {r.status_code}")
        # ?author=1
        ra = self.req(self.url("?author=1"), allow_redirects=False)
        author_slug = None
        if ra is not None:
            loc = ra.headers.get("Location", "")
            if ra.status_code in (301, 302, 303, 307, 308) and "/author/" in loc:
                mm = re.search(r"/author/([^/?#]+)", loc)
                if mm:
                    author_slug = urllib.parse.unquote(mm.group(1))
                    evidence.append(f"GET /?author=1 → HTTP {ra.status_code} "
                                    f"Location: {loc}")
            elif ra.status_code == 200:
                mm = re.search(r"author-([a-z0-9._-]+)", ra.text or "")
                if mm and mm.group(1) != "archive":
                    author_slug = mm.group(1)
                    evidence.append(f"GET /?author=1 → HTTP 200, gövdede "
                                    f"author-{author_slug} sınıfı")
            else:
                evidence.append(f"GET /?author=1 → HTTP {ra.status_code}")
        if author_slug and author_slug not in slugs:
            slugs.append(author_slug)
        self.meta["f01"] = {"slugs": slugs, "author_slug": author_slug}
        if slugs:
            self.add("F-01", "F-01 · Kullanıcı adı ifşası", "Orta", "BULGU",
                     f"Kullanıcı adı(ları) ifşa oluyor: {', '.join(slugs[:10])}",
                     "REST /wp/v2/users ucunu herkese kapatın (filtre veya eklenti) "
                     "ve ?author=N yönlendirmesini engelleyin.",
                     "\n".join(evidence))
        else:
            self.add("F-01", "F-01 · Kullanıcı adı ifşası", "İyi", "TEMİZ",
                     "REST kullanıcı ucu ve ?author=1 üzerinden kullanıcı adı sızmadı.",
                     "", "\n".join(evidence))

    def _check_f02(self):
        url = self.url("xmlrpc.php")
        data = ('<?xml version="1.0"?><methodCall><methodName>system.listMethods'
                '</methodName><params></params></methodCall>')
        r = self.req(url, method="POST", data=data,
                     headers={"Content-Type": "text/xml; charset=utf-8"})
        ev = []
        if r is None:
            self.meta["f02"] = {"active": False, "error": "istek hatası"}
            self.add("F-02", "F-02 · xmlrpc.php", "İyi", "HATA",
                     "xmlrpc.php yanıtı alınamadı.", "", "")
            return
        ev.append(f"POST /xmlrpc.php → HTTP {r.status_code}")
        methods = []
        if r.status_code == 200 and "<methodResponse" in (r.text or ""):
            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(r.text)
                methods = sorted({el.text.strip() for el in root.iter("string")
                                  if el.text and el.text.strip()})
            except Exception as e:
                ev.append(f"XML parse hatası: {e}")
        low = {m.lower() for m in methods}
        active = len(methods) > 0
        self.meta["f02"] = {
            "active": active, "method_count": len(methods),
            "multicall": "system.multicall" in low,
            "pingback": "pingback.ping" in low,
            "sample": methods[:12],
        }
        if active:
            ev.append(f"{len(methods)} metod cevaplanıyor")
            ev.append("system.multicall: " + ("VAR" if "system.multicall" in low else "YOK"))
            ev.append("pingback.ping: " + ("VAR" if "pingback.ping" in low else "YOK"))
            self.add("F-02", "F-02 · xmlrpc.php aktif", "Orta", "BULGU",
                     f"xmlrpc.php HTTP 200 ile {len(methods)} metod cevaplıyor "
                     f"(multicall: {'VAR' if 'system.multicall' in low else 'YOK'}, "
                     f"pingback: {'VAR' if 'pingback.ping' in low else 'YOK'}).",
                     "Kullanılmıyorsa xmlrpc.php'yi kapatın (filtre/sunucu engeli); "
                     "gerekiyorsa yalnızca gerekli metodlara izin verin. "
                     "system.multicall parola denemelerini hızlandırır; pingback "
                     "SSRF/yanıt yansıtma için kötüye kullanılabilir.",
                     "\n".join(ev))
        else:
            self.add("F-02", "F-02 · xmlrpc.php aktif", "İyi", "TEMİZ",
                     f"xmlrpc.php XML-RPC yanıtı vermiyor (HTTP {r.status_code}).",
                     "", "\n".join(ev))

    def _check_rest_root(self):
        r = self.req(self.url("?rest_route=/"))
        info = {"status": r.status_code if r is not None else None,
                "namespaces": [], "routes": 0}
        if r is not None and r.status_code == 200:
            try:
                data = r.json()
                if isinstance(data, dict):
                    info["namespaces"] = data.get("namespaces", [])[:20]
                    info["routes"] = len(data.get("routes", {}) or {})
            except Exception:
                pass
        self.meta["rest_root"] = info
        if info["routes"]:
            self.add("REST", "REST API namespace/route ifşası", "Bilgi", "BİLGİ",
                     f"REST kökü {info['routes']} route ve "
                     f"{len(info['namespaces'])} namespace açıklıyor.",
                     "Kullanılmayan uçları kısıtlayın; eklenti namespace'lerini "
                     "herkese açık bırakmayın.",
                     "Namespace'ler: " + ", ".join(info["namespaces"]))

    def _check_login_register(self):
        rl = self.req(self.url("wp-login.php"))
        login_status = rl.status_code if rl is not None else None
        rr = self.req(self.url("wp-login.php?action=register"), allow_redirects=False)
        reg_open = False
        reg_info = ""
        if rr is not None:
            if rr.status_code == 200 and re.search(r"register|registration|user_login",
                                                   rr.text or "", re.I):
                # 302/redirect kontrolü de var
                if "<form" in (rr.text or "").lower() and "wp-submit" in (rr.text or "").lower():
                    reg_open = True
            reg_info = f"GET /wp-login.php?action=register → HTTP {rr.status_code}"
        self.meta["login"] = {"status": login_status, "register_open": reg_open}
        if login_status == 200:
            self.add("LOGIN", "Giriş sayfası herkese açık", "Bilgi", "BİLGİ",
                     "wp-login.php HTTP 200 döndürüyor (standart WordPress).",
                     "2FA, giriş deneme limiti, fail2ban/WAF ve mümkünse "
                     "özel giriş URL'si ekleyin.",
                     f"GET /wp-login.php → HTTP {login_status}\n{reg_info}")
        if reg_open:
            self.add("REG", "Kullanıcı kaydı açık", "Orta", "BULGU",
                     "wp-login.php?action=register kayıt formu gösteriyor.",
                     "Kayıt gerekiyorsa moderasyon/CAPTCHA ekleyin; değilse "
                     "Ayarlar > Genel > Üyeliğe izin ver seçeneğini kapatın.",
                     reg_info)

    def _check_backup_dir(self):
        path = "wp-content/ai1wm-backups/"
        r = self.req(self.url(path))
        if r is not None and r.status_code == 200:
            text = (r.text or "")[:300]
            self.meta["backup_dir"] = {"status": 200, "size": len(r.content)}
            self.add("BACKUP", "Yedek klasörü erişilebilir", "Düşük", "BULGU",
                     f"/{path} HTTP 200 döndürüyor ({len(r.content)} bayt).",
                     "Klasörü sunucu/.htaccess ile dışarıya kapatın; yedekleri "
                     "web kökü dışında tutun ve eski yedekleri silin. İçerik "
                     "listelenebiliyorsa önem Kritik'e yükselir.",
                     f"HTTP 200 · {len(r.content)} bayt\n{text}")
        else:
            st = r.status_code if r is not None else "?"
            self.meta["backup_dir"] = {"status": st}
            self.add("BACKUP", "Yedek klasörü erişimi", "İyi", "TEMİZ",
                     f"/{path} → HTTP {st}.", "", "")

    def _check_email_dns(self):
        if not shutil.which("dig"):
            self.meta["dns"] = {"note": "dig bulunamadı"}
            return
        def txt(name):
            try:
                p = subprocess.run(["dig", "+short", "+time=4", "+tries=1", "TXT", name],
                                   capture_output=True, text=True, timeout=8)
                return [l.strip().strip('"') for l in p.stdout.splitlines() if l.strip()]
            except Exception as e:
                return [f"ERR: {e}"]
        spf_list = txt(self.host)
        dmarc_list = txt("_dmarc." + self.host)
        spf = next((v for v in spf_list if "v=spf1" in v), None)
        dmarc = next((v for v in dmarc_list if "v=dmarc1" in v.lower()), None)
        self.meta["dns"] = {"spf": spf, "dmarc": dmarc}
        issues = []
        if not spf:
            issues.append("SPF kaydı yok")
        elif "~all" in spf:
            issues.append(f"SPF yumuşak geçer (~all): {spf}")
        elif "-all" not in spf:
            issues.append(f"SPF sonu belirsiz: {spf}")
        if not dmarc:
            issues.append("DMARC kaydı yok")
        elif "p=none" in dmarc.lower():
            issues.append(f"DMARC yalnızca izleme modunda (p=none): {dmarc}")
        elif "p=quarantine" in dmarc.lower():
            issues.append(f"DMARC p=quarantine (reject önerilir): {dmarc}")
        if issues:
            self.add("DNS", "E-posta kimlik doğrulama (SPF/DMARC)", "Düşük-Orta", "BULGU",
                     "E-posta kimlik doğrulama politikası zayıf.",
                     "DMARC'i p=quarantine ardından p=reject'e yükseltin, DKIM "
                     "imzalama ekleyin, SPF'i -all yapın.",
                     "\n".join(issues))
        else:
            self.add("DNS", "E-posta kimlik doğrulama (SPF/DMARC)", "İyi", "TEMİZ",
                     f"SPF: {spf or '-'}\nDMARC: {dmarc or '-'}", "", "")

    def _run_kali_tools(self):
        cmds = []
        if shutil.which("whatweb"):
            cmds.append(("whatweb", ["whatweb", "-a", "1", "--no-errors",
                                     "--color=never", self.root], 45))
        if shutil.which("sslscan") and self.scheme == "https":
            cmds.append(("sslscan", ["sslscan", "--no-colour", self.host], 40))
        if shutil.which("nmap"):
            cmds.append(("nmap", ["nmap", "-Pn", "-n", "-sV", "--version-light",
                                  "-p", "80,443", "--host-timeout", "35s",
                                  self.host], 50))
        for name, cmd, tmo in cmds:
            if self.stop_cb():
                raise InterruptedError("Tarama kullanıcı tarafından durduruldu")
            self.log(f"    → {name}: {' '.join(cmd)}")
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
                out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
                out = out.strip()[:8000]
                rc = p.returncode
            except subprocess.TimeoutExpired as e:
                out = f"Zaman aşımı ({tmo}s)."
                rc = -1
            except Exception as e:
                out = f"Çalıştırılamadı: {type(e).__name__}: {e}"
                rc = -1
            self.tools[name] = {"cmd": " ".join(cmd), "rc": rc, "output": out}
            first = " | ".join(l.strip() for l in out.splitlines()[:3] if l.strip())
            self.add(f"TOOL-{name}", f"Kali aracı: {name}", "Bilgi", "BİLGİ",
                     f"{name} çalıştı (rc={rc}).", "", out[:4000])

    def _report(self, started, elapsed):
        findings = sorted(self.findings, key=lambda f: SEV_ORDER.get(f["severity"], 9))
        counts = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return {
            "app": f"{APP_NAME} v{APP_VER}",
            "target": self.target,
            "host": self.host,
            "started": started,
            "finished": now_iso(),
            "elapsed_sec": round(elapsed, 2),
            "mode": "salt-okunur / non-destructive",
            "authorized": True,
            "counts": counts,
            "findings": findings,
            "headers": self.headers_info,
            "tech": self.tech,
            "tls": self.tls,
            "tools": self.tools,
            "meta": self.meta,
        }


# =====================================================================
#  HTML REPORT
# =====================================================================
def esc(x):
    return html.escape("" if x is None else str(x))


def render_html(rep):
    counts = rep.get("counts", {})
    findings = rep.get("findings", [])
    host = rep.get("host") or rep.get("target", "hedef")
    sev_chip = lambda s: (f'<span class="sev" style="background:{SEV_COLOR.get(s, "#475569")}22;'
                          f'color:{SEV_COLOR.get(s, "#475569")};border:1px solid '
                          f'{SEV_COLOR.get(s, "#475569")}55">{esc(s)}</span>')

    # özet kartları
    chips = []
    for s in ("Kritik", "Yüksek", "Orta", "Düşük", "Bilgi", "İyi"):
        if counts.get(s):
            chips.append(f'<div class="stat" style="border-top:3px solid {SEV_COLOR[s]}">'
                         f'<b>{counts[s]}</b><span>{s}</span></div>')

    # özet tablo
    rows = []
    for f in findings:
        if f["status"] in ("BULGU", "BİLGİ", "HATA"):
            rows.append(
                f"<tr><td><code>{esc(f['id'])}</code></td>"
                f"<td>{sev_chip(f['severity'])}</td>"
                f"<td>{esc(f['title'])}</td>"
                f"<td>{esc(f['summary'])}</td></tr>")
    summary_table = ("<table><tr><th>#</th><th>Önem</th><th>Bulgu</th><th>Özet</th></tr>"
                     + ("".join(rows) or '<tr><td colspan="4">Bulgu yok.</td></tr>')
                     + "</table>")

    # detay kartları
    cards = []
    for f in findings:
        evidence = f'<pre>{esc(f["evidence"])}</pre>' if f.get("evidence") else ""
        detail = f'<p class="kv"><b>Öneri:</b> {esc(f["detail"])}</p>' if f.get("detail") else ""
        status_cls = {"BULGU": "st-bulgu", "TEMİZ": "st-temiz",
                      "HATA": "st-hata"}.get(f["status"], "st-bilgi")
        cards.append(
            f'<div class="finding">'
            f'<div class="f-head"><h3>{esc(f["title"])} {sev_chip(f["severity"])}</h3>'
            f'<span class="status {status_cls}">{esc(f["status"])}</span></div>'
            f'<p class="kv"><b>Özet:</b> {esc(f["summary"])}</p>{detail}{evidence}</div>')

    # başlık tablosu
    hdr = rep.get("headers", {})
    hdr_rows = "".join(
        f"<tr><td><code>{esc(k)}</code></td><td>{esc(v)}</td></tr>"
        for k, v in sorted(hdr.items()) if k in (
            "server", "x-powered-by", "strict-transport-security",
            "content-security-policy", "x-frame-options", "x-content-type-options",
            "referrer-policy", "permissions-policy", "access-control-allow-origin",
            "content-type", "cache-control"))

    # araç çıktıları
    tool_html = ""
    for name, t in (rep.get("tools") or {}).items():
        tool_html += (f'<h3>{esc(name)}</h3><p class="muted">{esc(t.get("cmd"))} '
                      f'(rc={t.get("rc")})</p><pre>{esc(t.get("output", ""))[:5000]}</pre>')

    tech = rep.get("tech") or {}
    tls = rep.get("tls") or {}
    meta = rep.get("meta") or {}
    f01 = meta.get("f01") or {}
    f02 = meta.get("f02") or {}

    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Güvenlik Değerlendirme Raporu — {esc(host)}</title>
<style>
:root{{--bg:#f7f8fa;--card:#fff;--ink:#1f2430;--muted:#5b6675;--line:#e3e7ee}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);line-height:1.55;font-size:15px;
font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}}
.wrap{{max-width:980px;margin:0 auto;padding:32px 20px 64px}}
header.cover{{background:linear-gradient(135deg,#0f172a,#1e293b 55%,#0c4a6e);color:#fff;
border-radius:14px;padding:34px 32px;margin-bottom:24px}}
header.cover .tag{{display:inline-block;background:#0ea5e9;color:#fff;font-size:12px;
font-weight:700;letter-spacing:.06em;padding:4px 10px;border-radius:20px;margin-bottom:14px}}
header.cover h1{{margin:0 0 6px;font-size:28px;line-height:1.2}}
header.cover p{{margin:2px 0;color:#cbd5e1;font-size:14px}}
.meta{{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-top:18px}}
.meta div{{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.14);
border-radius:8px;padding:10px 12px;font-size:13px}}
.meta b{{display:block;color:#fff;font-size:11px;text-transform:uppercase;
letter-spacing:.08em;margin-bottom:2px;opacity:.8}}
section{{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:22px 24px;margin-bottom:20px}}
h2{{margin:0 0 14px;font-size:19px;border-bottom:2px solid var(--line);padding-bottom:8px}}
h3{{font-size:15px;margin:16px 0 6px}}
p{{margin:8px 0}}
.muted{{color:var(--muted);font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13.5px;margin:10px 0}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{background:#f3f5f9;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}}
.sev{{display:inline-block;font-weight:700;font-size:11.5px;padding:2px 9px;
border-radius:20px;white-space:nowrap}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:12px 0}}
.stat{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:10px 14px;
display:flex;flex-direction:column}}
.stat b{{font-size:24px;line-height:1.1}}
.stat span{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.05em}}
.finding{{border-left:4px solid #94a3b8;padding:4px 0 4px 16px;margin:18px 0}}
.f-head{{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}}
.f-head h3{{margin:0}}
.status{{font-size:11.5px;font-weight:700;padding:2px 9px;border-radius:20px}}
.st-bulgu{{background:#fdecea;color:#b91c1c}}
.st-temiz{{background:#e9f7ef;color:#15803d}}
.st-bilgi{{background:#e8f0fe;color:#1d4ed8}}
.st-hata{{background:#fef3c7;color:#92400e}}
.kv{{font-size:13.5px}}
code{{background:#eef1f6;padding:1px 6px;border-radius:5px;font-family:Consolas,monospace;
font-size:12.5px;word-break:break-all}}
pre{{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:8px;overflow:auto;
font-family:Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word;
max-height:420px}}
.note{{background:#fff8e6;border:1px solid #f0e0b0;border-radius:8px;padding:12px 14px;font-size:13.5px}}
footer{{color:var(--muted);font-size:12px;text-align:center;margin-top:26px}}
@media print{{body{{background:#fff}}section,header.cover{{break-inside:avoid}}}}
@media(max-width:640px){{.meta{{grid-template-columns:1fr}}}}
</style></head><body><div class="wrap">
<header class="cover">
  <span class="tag">GÜVENLİK DEĞERLENDİRME RAPORU</span>
  <h1>{esc(host)} — Web Uygulaması İncelemesi</h1>
  <p>Kali WebSec Studio v{APP_VER} · Salt-okunur / Non-Destructive</p>
  <div class="meta">
    <div><b>Hedef</b><span>{esc(rep.get('target'))}</span></div>
    <div><b>Rapor Tarihi</b><span>{esc(rep.get('finished'))}</span></div>
    <div><b>Mod</b><span>Yetkili sahip onayı · {esc(rep.get('mode'))}</span></div>
    <div><b>Süre</b><span>{esc(rep.get('elapsed_sec'))} sn</span></div>
  </div>
</header>

<section>
  <h2>1. Yönetici Özeti</h2>
  <div class="stats">{''.join(chips)}</div>
  <p>Bu rapor <b>salt-okunur</b> isteklerle (GET/HEAD + xmlrpc
  <code>system.listMethods</code>) hazırlanmıştır. Parola denemesi, login formu
  gönderimi, pingback tetikleme veya exploit yapılmamıştır.</p>
  {summary_table}
</section>

<section>
  <h2>2. Bulgular ve Detaylar</h2>
  {''.join(cards) or '<p>Bulgu yok.</p>'}
</section>

<section>
  <h2>3. Teknik Ek</h2>
  <h3>HTTP Yanıt Başlıkları</h3>
  <table><tr><th>Başlık</th><th>Değer</th></tr>{hdr_rows}</table>
  <h3>Tespit</h3>
  <p class="muted">WordPress: {esc(tech.get('wordpress'))} · Generator:
  {esc(tech.get('generator'))} · Temalar: {esc(', '.join(tech.get('themes') or []))} ·
  Eklentiler: {esc(', '.join(tech.get('plugins') or []))}</p>
  <p class="muted">F-01 slug'ları: {esc(', '.join(f01.get('slugs') or []))} ·
  F-02 aktif: {esc(f02.get('active'))} · metod sayısı: {esc(f02.get('method_count'))}</p>
  <h3>TLS</h3>
  <pre>{esc(json.dumps(tls, ensure_ascii=False, indent=2))}</pre>
  {('<h3>Kali Araç Çıktıları</h3>' + tool_html) if tool_html else ''}
</section>

<section>
  <h2>4. Kapsam &amp; Sınırlar</h2>
  <ul>
    <li>Yalnızca yetkili/sahibi olunan hedefe karşı salt-okunur değerlendirme.</li>
    <li>Parola saldırısı, kaba kuvvet, exploit, form gönderimi ve pingback tetikleme yok.</li>
    <li>Bulgular tek zaman noktasındaki yanıtlara dayanır; yapılandırma değişebilir.</li>
  </ul>
</section>
<footer>{esc(host)} · Kali WebSec Studio v{APP_VER} · {esc(rep.get('finished'))} ·
Yalnızca yetkili değerlendirme içindir</footer>
</div></body></html>"""


# =====================================================================
#  GUI
# =====================================================================
def launch_gui():
    from PyQt6 import QtCore, QtGui, QtWidgets

    class Worker(QtCore.QThread):
        log = QtCore.pyqtSignal(str)
        progress = QtCore.pyqtSignal(int)
        finding = QtCore.pyqtSignal(dict)
        done = QtCore.pyqtSignal(dict)
        failed = QtCore.pyqtSignal(str)

        def __init__(self, target, options):
            super().__init__()
            self.target = target
            self.options = options
            self._stop = False

        def stop(self):
            self._stop = True

        def run(self):
            try:
                sc = Scanner(
                    self.target, self.options,
                    log_cb=lambda m: self.log.emit(m),
                    progress_cb=lambda p: self.progress.emit(p),
                    finding_cb=lambda f: self.finding.emit(f),
                    stop_cb=lambda: self._stop,
                )
                rep = sc.run()
                self.done.emit(rep)
            except InterruptedError as e:
                self.log.emit(f"⏹ {e}")
                self.done.emit({})
            except Exception as e:
                self.failed.emit(f"{type(e).__name__}: {e}")
                self.done.emit({})

    class MainWindow(QtWidgets.QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle(f"{APP_NAME} v{APP_VER} — Yetkili Web Güvenlik Değerlendirme")
            self.resize(1180, 800)
            self.worker = None
            self.report = None
            self.last_html_path = None
            self._build_style()
            self._build_ui()

        # -------------------------------------------------------- style
        def _build_style(self):
            self.setStyleSheet("""
            QMainWindow, QWidget { background:#0b1220; color:#e2e8f0;
                font-family:'Segoe UI','DejaVu Sans',sans-serif; font-size:13px; }
            QLabel#title { font-size:22px; font-weight:800; color:#38bdf8; letter-spacing:.5px; }
            QLabel#subtitle { color:#94a3b8; font-size:12.5px; }
            QLabel#warn { color:#fbbf24; font-weight:600; }
            QFrame#card { background:#111a2e; border:1px solid #22304a; border-radius:12px; }
            QLineEdit { background:#0b1220; border:1px solid #2b3b57; border-radius:8px;
                padding:9px 12px; color:#e2e8f0; font-size:14px; }
            QLineEdit:focus { border-color:#38bdf8; }
            QPushButton { background:#1d4ed8; border:none; border-radius:8px; padding:9px 16px;
                color:white; font-weight:700; }
            QPushButton:hover { background:#2563eb; }
            QPushButton:disabled { background:#334155; color:#94a3b8; }
            QPushButton#accent { background:#0ea5e9; color:#02121f; }
            QPushButton#accent:hover { background:#38bdf8; }
            QPushButton#ghost { background:#1e293b; border:1px solid #334155; }
            QPushButton#ghost:hover { background:#273449; }
            QCheckBox { color:#cbd5e1; spacing:7px; }
            QCheckBox#auth { color:#fbbf24; font-weight:600; }
            QProgressBar { background:#0b1220; border:1px solid #22304a; border-radius:7px;
                height:16px; text-align:center; color:#e2e8f0; font-size:11px; }
            QProgressBar::chunk { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,
                stop:0 #0ea5e9, stop:1 #22d3ee); border-radius:6px; }
            QTableWidget { background:#0b1220; alternate-background-color:#0f172a;
                border:1px solid #22304a; border-radius:8px; gridline-color:#1e293b;
                selection-background-color:#1d4ed8; }
            QHeaderView::section { background:#111a2e; color:#94a3b8; border:none;
                padding:7px; font-weight:700; font-size:11.5px; }
            QTabWidget::pane { border:1px solid #22304a; border-radius:8px; background:#0b1220; }
            QTabBar::tab { background:#111a2e; color:#94a3b8; padding:8px 16px;
                border-top-left-radius:8px; border-top-right-radius:8px; margin-right:2px; }
            QTabBar::tab:selected { background:#0b1220; color:#38bdf8; font-weight:700; }
            QPlainTextEdit { background:#0b1220; color:#cbd5e1; border:none;
                font-family:'JetBrains Mono','Consolas',monospace; font-size:12px; }
            QStatusBar { background:#111a2e; color:#94a3b8; }
            """)

        # -------------------------------------------------------- ui
        def _build_ui(self):
            central = QtWidgets.QWidget()
            self.setCentralWidget(central)
            root = QtWidgets.QVBoxLayout(central)
            root.setContentsMargins(18, 16, 18, 12)
            root.setSpacing(12)

            # header
            hdr = QtWidgets.QHBoxLayout()
            left = QtWidgets.QVBoxLayout()
            t = QtWidgets.QLabel("🛡  KALI WEBSEC STUDIO")
            t.setObjectName("title")
            s = QtWidgets.QLabel("Yetkili Web Güvenlik Değerlendirme Paneli · "
                                 "salt-okunur · Python + Kali araçları")
            s.setObjectName("subtitle")
            left.addWidget(t); left.addWidget(s)
            hdr.addLayout(left); hdr.addStretch()
            badge = QtWidgets.QLabel("v" + APP_VER)
            badge.setStyleSheet("background:#0c4a6e;color:#7dd3fc;padding:4px 10px;"
                                "border-radius:12px;font-weight:700;")
            hdr.addWidget(badge)
            root.addLayout(hdr)

            # auth card
            card1 = QtWidgets.QFrame(); card1.setObjectName("card")
            c1 = QtWidgets.QVBoxLayout(card1); c1.setContentsMargins(14, 12, 14, 12)
            self.chk_auth = QtWidgets.QCheckBox(
                "Bu hedefin sahibiyim veya yazılı değerlendirme yetkim var — "
                "salt-okunur taramayı onaylıyorum")
            self.chk_auth.setObjectName("auth")
            self.chk_auth.stateChanged.connect(self._update_buttons)
            c1.addWidget(self.chk_auth)

            row = QtWidgets.QHBoxLayout()
            self.edit_target = QtWidgets.QLineEdit()
            self.edit_target.setPlaceholderText("https://ornek-site.com")
            self.edit_target.returnPressed.connect(self.start_scan)
            row.addWidget(self.edit_target, 1)
            self.btn_start = QtWidgets.QPushButton("▶  Taramayı Başlat")
            self.btn_start.setObjectName("accent")
            self.btn_start.clicked.connect(self.start_scan)
            self.btn_stop = QtWidgets.QPushButton("⏹  Durdur")
            self.btn_stop.setObjectName("ghost")
            self.btn_stop.clicked.connect(self.stop_scan)
            self.btn_stop.setEnabled(False)
            self.btn_report = QtWidgets.QPushButton("📄  Raporu Aç")
            self.btn_report.setObjectName("ghost")
            self.btn_report.clicked.connect(self.open_report)
            self.btn_report.setEnabled(False)
            row.addWidget(self.btn_start)
            row.addWidget(self.btn_stop)
            row.addWidget(self.btn_report)
            c1.addLayout(row)

            opt_row = QtWidgets.QHBoxLayout()
            self.chk_tools = QtWidgets.QCheckBox("Kali araçları (whatweb, sslscan, nmap)")
            self.chk_tools.setChecked(True)
            self.chk_dns = QtWidgets.QCheckBox("DNS: SPF / DMARC")
            self.chk_dns.setChecked(True)
            self.chk_sensitive = QtWidgets.QCheckBox("Gizli dosya kontrolleri (.env, .git, yedekler)")
            self.chk_sensitive.setChecked(True)
            self.chk_tls = QtWidgets.QCheckBox("TLS sertifikası")
            self.chk_tls.setChecked(True)
            for c in (self.chk_tools, self.chk_dns, self.chk_sensitive, self.chk_tls):
                opt_row.addWidget(c)
            opt_row.addStretch()
            note = QtWidgets.QLabel("Parola denemesi / brute-force / exploit yok")
            note.setObjectName("warn")
            opt_row.addWidget(note)
            c1.addLayout(opt_row)
            root.addWidget(card1)

            # progress
            self.progress = QtWidgets.QProgressBar()
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
            self.progress.setFormat("%p%")
            root.addWidget(self.progress)

            # split
            split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
            self.table = QtWidgets.QTableWidget(0, 4)
            self.table.setHorizontalHeaderLabels(["Önem", "Durum", "Bulgu", "Özet"])
            self.table.horizontalHeader().setSectionResizeMode(
                0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
            self.table.horizontalHeader().setSectionResizeMode(
                1, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
            self.table.horizontalHeader().setSectionResizeMode(
                2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
            self.table.horizontalHeader().setStretchLastSection(True)
            self.table.verticalHeader().setVisible(False)
            self.table.setAlternatingRowColors(True)
            self.table.setSelectionBehavior(
                QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
            self.table.setEditTriggers(
                QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
            self.table.itemSelectionChanged.connect(self._show_detail)
            split.addWidget(self.table)

            self.tabs = QtWidgets.QTabWidget()
            self.log_view = QtWidgets.QPlainTextEdit()
            self.log_view.setReadOnly(True)
            self.log_view.setMaximumBlockCount(5000)
            self.detail_view = QtWidgets.QPlainTextEdit()
            self.detail_view.setReadOnly(True)
            self.tabs.addTab(self.log_view, "Olay Günlüğü")
            self.tabs.addTab(self.detail_view, "Bulgu Detayı")
            split.addWidget(self.tabs)
            split.setSizes([620, 520])
            split.setStretchFactor(0, 3)
            split.setStretchFactor(1, 2)
            root.addWidget(split, 1)

            self.status = self.statusBar()
            self.status.showMessage("Hazır — hedef girin ve yetki kutusunu işaretleyin.")

        # -------------------------------------------------------- actions
        def _update_buttons(self):
            running = self.worker is not None and self.worker.isRunning()
            self.btn_start.setEnabled(self.chk_auth.isChecked() and not running)
            self.btn_report.setEnabled(bool(self.last_html_path) and not running)

        def append_log(self, msg):
            self.log_view.appendPlainText(msg)

        def start_scan(self):
            if not self.chk_auth.isChecked():
                QtWidgets.QMessageBox.warning(
                    self, "Yetki onayı",
                    "Devam etmek için yetki onay kutusunu işaretleyin.")
                return
            target = self.edit_target.text().strip()
            if not target:
                QtWidgets.QMessageBox.information(
                    self, "Hedef gerekli", "Bir URL girin (ör. https://site.com).")
                return
            if "://" not in target:
                target = "https://" + target
                self.edit_target.setText(target)
            if urllib.parse.urlparse(target).scheme not in ("http", "https"):
                QtWidgets.QMessageBox.warning(
                    self, "Geçersiz hedef", "Yalnızca http:// veya https:// desteklenir.")
                return
            self.table.setRowCount(0)
            self.log_view.clear()
            self.detail_view.clear()
            self.progress.setValue(0)
            self.report = None
            self.last_html_path = None
            self.btn_report.setEnabled(False)
            self.btn_start.setEnabled(False)
            self.btn_stop.setEnabled(True)
            self.status.showMessage(f"Taranıyor: {target}")
            self.append_log(f"=== {APP_NAME} v{APP_VER} ===")
            self.append_log(f"Hedef: {target}")
            self.append_log("Mod: salt-okunur / non-destructive "
                            "(parola denemesi, brute-force, exploit YOK)")
            self.append_log("")

            import threading
            self._lock = threading.Lock()
            opts = {
                "tools": self.chk_tools.isChecked(),
                "dns": self.chk_dns.isChecked(),
                "sensitive": self.chk_sensitive.isChecked(),
                "tls": self.chk_tls.isChecked(),
            }
            self.worker = Worker(target, opts)
            self.worker.log.connect(self.append_log)
            self.worker.progress.connect(self.progress.setValue)
            self.worker.finding.connect(self.add_finding_row)
            self.worker.done.connect(self.scan_done)
            self.worker.failed.connect(lambda e: self.append_log(f"[HATA] {e}"))
            self.worker.start()

        def stop_scan(self):
            if self.worker and self.worker.isRunning():
                self.worker.stop()
                self.append_log("⏹ Durdurma isteği gönderildi…")
                self.status.showMessage("Durduruluyor…")

        def add_finding_row(self, f):
            row = self.table.rowCount()
            self.table.insertRow(row)
            sev_item = QtWidgets.QTableWidgetItem(f["severity"])
            sev_item.setForeground(QtGui.QBrush(QtGui.QColor(SEV_COLOR.get(f["severity"], "#94a3b8"))))
            sev_item.setData(QtCore.Qt.ItemDataRole.UserRole, f)
            st_item = QtWidgets.QTableWidgetItem(f["status"])
            self.table.setItem(row, 0, sev_item)
            self.table.setItem(row, 1, st_item)
            self.table.setItem(row, 2, QtWidgets.QTableWidgetItem(f["title"]))
            self.table.setItem(row, 3, QtWidgets.QTableWidgetItem(f["summary"]))
            self.table.resizeRowToContents(row)

        def _show_detail(self):
            items = self.table.selectedItems()
            if not items:
                return
            f = self.table.item(items[0].row(), 0).data(QtCore.Qt.ItemDataRole.UserRole)
            if not f:
                return
            txt = (f"[{f['id']}] {f['title']}\n"
                   f"Önem: {f['severity']}   Durum: {f['status']}\n\n"
                   f"ÖZET\n{f['summary']}\n")
            if f.get("detail"):
                txt += f"\nÖNERİ\n{f['detail']}\n"
            if f.get("evidence"):
                txt += f"\nKANIT / ÇIKTI\n{f['evidence']}\n"
            self.detail_view.setPlainText(txt)
            self.tabs.setCurrentIndex(1)

        def scan_done(self, rep):
            self.btn_stop.setEnabled(False)
            self.worker = None
            if rep:
                self.report = rep
                try:
                    path = os.path.join(
                        DESKTOP,
                        f"Guvenlik-Raporu-{rep.get('host','hedef')}-"
                        f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.html")
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(render_html(rep))
                    self.last_html_path = path
                    self.append_log("")
                    self.append_log(f"✔ Tarama tamamlandı ({rep.get('elapsed_sec')} sn). "
                                    f"Bulgu sayısı: {len(rep.get('findings', []))}")
                    self.append_log(f"📄 Rapor kaydedildi: {path}")
                    self.status.showMessage(f"Tamamlandı — rapor: {path}")
                except Exception as e:
                    self.append_log(f"[HATA] Rapor yazılamadı: {e}")
                    self.status.showMessage("Tamamlandı (rapor yazılamadı)")
            else:
                self.status.showMessage("Tarama durduruldu.")
            self.progress.setValue(100 if rep else self.progress.value())
            self._update_buttons()

        def open_report(self):
            if not self.last_html_path:
                return
            if os.path.exists(self.last_html_path):
                QtGui.QDesktopServices.openUrl(
                    QtCore.QUrl.fromLocalFile(self.last_html_path))
            else:
                QtWidgets.QMessageBox.warning(self, "Rapor yok",
                                              "Rapor dosyası bulunamadı.")

    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    if "--scan" in sys.argv:
        # CLI test modu: python3 websec_studio.py --scan https://site.com [--html out.html]
        args = sys.argv[sys.argv.index("--scan") + 1:]
        if not args:
            print("kullanım: --scan URL [--html dosya.html]"); sys.exit(2)
        target = args[0]
        out_html = args[args.index("--html") + 1] if "--html" in args else None
        sc = Scanner(target, {"tools": True, "dns": True, "sensitive": True, "tls": True},
                     log_cb=print, progress_cb=lambda p: None, finding_cb=lambda f: None)
        rep = sc.run()
        print(f"\nBulgular: {len(rep['findings'])} · süre: {rep['elapsed_sec']} sn")
        for f in rep["findings"]:
            print(f"  [{f['severity']:<8}] {f['status']:<6} {f['title']} — {f['summary']}")
        if out_html:
            with open(out_html, "w", encoding="utf-8") as fh:
                fh.write(render_html(rep))
            print("HTML rapor:", out_html)
        sys.exit(0)
    launch_gui()
