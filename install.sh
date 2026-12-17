#!/usr/bin/env bash
# Kali WebSec Studio — tek tık kurulum betiği
# Çalıştırılabilir dosyayı ~/.local/bin'e kurar ve masaüstü kısayolu oluşturur.
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/kali-websec-studio"

if [ ! -x "$BIN" ]; then
    echo "HATA: '$BIN' bulunamadı veya çalıştırılabilir değil." >&2
    exit 1
fi

mkdir -p "$HOME/.local/bin"
install -m 755 "$BIN" "$HOME/.local/bin/kali-websec-studio"
echo "[+] Kuruldu: $HOME/.local/bin/kali-websec-studio"

# Masaüstü kısayolu
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
[ -n "$DESKTOP_DIR" ] || DESKTOP_DIR="$HOME/Desktop"
mkdir -p "$DESKTOP_DIR"
SHORTCUT="$DESKTOP_DIR/kali-websec-studio.desktop"
cat > "$SHORTCUT" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Kali WebSec Studio
Comment=Yetkili web güvenlik değerlendirme paneli — salt-okunur, HTML raporlu
Exec=$HOME/.local/bin/kali-websec-studio
Icon=security-high
Terminal=false
Categories=Network;Security;
StartupNotify=true
EOF
chmod +x "$SHORTCUT"
gio set "$SHORTCUT" metadata::trusted true 2>/dev/null || true
echo "[+] Masaüstü kısayolu: $SHORTCUT"

# Uygulama menüsü kaydı
APPS="$HOME/.local/share/applications"
mkdir -p "$APPS"
cp "$SHORTCUT" "$APPS/kali-websec-studio.desktop"
echo "[+] Uygulama menüsüne eklendi."

echo
echo "Hazır! Masaüstündeki 'Kali WebSec Studio' simgesine tıkla veya şunu çalıştır:"
echo "    $HOME/.local/bin/kali-websec-studio"
