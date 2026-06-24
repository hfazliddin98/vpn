#!/bin/bash
# deb paketini yaratish scripti (Faqat Server uchun)

# Xatolik yuz bersa script to'xtaydi
set -e

echo "=== VPN SERVER LOYIHASINI .DEB PAKETGA QADOQLASH ==="

# 1. Loyihani kompilatsiya qilamiz
echo "1. Kod kompilatsiya qilinmoqda..."
make

# O'rnatish katalogini tayyorlaymiz
SERVER_DIR="build_server"

# Eski kataloglarni tozalaymiz
rm -rf "$SERVER_DIR"
rm -f simple-vpn-server.deb

# ==========================================
# SERVER DEB PAKETINI YARATISH
# ==========================================
echo "2. Server paketining tuzilishi yaratilmoqda..."
mkdir -p "$SERVER_DIR/DEBIAN"
mkdir -p "$SERVER_DIR/usr/bin"
mkdir -p "$SERVER_DIR/etc/systemd/system"

# Binarni ko'chiramiz
cp vpn_server "$SERVER_DIR/usr/bin/"

# Control faylini yaratamiz
cat <<EOT > "$SERVER_DIR/DEBIAN/control"
Package: simple-vpn-server
Version: 1.0.0
Section: net
Priority: optional
Architecture: amd64
Depends: libssl3
Maintainer: VPN Developer <admin@vpn.local>
Description: Simple VPN Server using Linux TUN interface.
 Provides a lightweight secure UDP-based VPN tunnel.
EOT

# Post-install script (service'larni qayta yuklash va yoqish uchun)
cat <<EOT > "$SERVER_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
systemctl daemon-reload
echo "Simple VPN Server paketi o'rnatildi. Uni ishga tushirish uchun: sudo systemctl start vpn-server"
EOT
chmod 755 "$SERVER_DIR/DEBIAN/postinst"

# Systemd Service faylini yaratamiz
cat <<EOT > "$SERVER_DIR/etc/systemd/system/vpn-server.service"
[Unit]
Description=Simple VPN Server Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/vpn_server
Restart=always

[Install]
WantedBy=multi-user.target
EOT

# Server .deb faylini yig'amiz
echo "Server .deb paketi yig'ilmoqda..."
dpkg-deb --build "$SERVER_DIR" simple-vpn-server.deb

# Vaqtincha yaratilgan kataloglarni o'chiramiz
rm -rf "$SERVER_DIR"

echo "=== MUVAFFAQIYATLI YAKUNLANDI ==="
echo "Yaratilgan paket:"
echo " - simple-vpn-server.deb"
