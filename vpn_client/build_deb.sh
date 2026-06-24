#!/bin/bash
# deb paketini yaratish scripti (Faqat Client uchun)

# Xatolik yuz bersa script to'xtaydi
set -e

echo "=== VPN CLIENT LOYIHASINI .DEB PAKETGA QADOQLASH ==="

# 1. Loyihani kompilatsiya qilamiz
echo "1. Kod kompilatsiya qilinmoqda..."
make

# O'rnatish katalogini tayyorlaymiz
CLIENT_DIR="build_client"

# Eski kataloglarni tozalaymiz
rm -rf "$CLIENT_DIR"
rm -f simple-vpn-client.deb

# ==========================================
# CLIENT DEB PAKETINI YARATISH
# ==========================================
echo "2. Client paketining tuzilishi yaratilmoqda..."
mkdir -p "$CLIENT_DIR/DEBIAN"
mkdir -p "$CLIENT_DIR/usr/bin"
mkdir -p "$CLIENT_DIR/etc/systemd/system"

# Binarni ko'chiramiz
cp vpn_client "$CLIENT_DIR/usr/bin/"

# Control faylini yaratamiz
cat <<EOT > "$CLIENT_DIR/DEBIAN/control"
Package: simple-vpn-client
Version: 1.0.0
Section: net
Priority: optional
Architecture: amd64
Depends: libssl3
Maintainer: VPN Developer <admin@vpn.local>
Description: Simple VPN Client using Linux TUN interface.
 Connects to simple-vpn-server via UDP.
EOT

# Post-install script
cat <<EOT > "$CLIENT_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
systemctl daemon-reload

if [ ! -f /etc/simple-vpn/client.env ]; then
    mkdir -p /etc/simple-vpn
    cat <<EOF > /etc/simple-vpn/client.env
# VPN Serverning tashqi IP manzilini kiriting
SERVER_IP=127.0.0.1
EOF
fi

echo "Simple VPN Client paketi o'rnatildi."
echo "Sozlamalarni tahrirlash: /etc/simple-vpn/client.env"
echo "Xizmatni ishga tushirish: sudo systemctl start vpn-client"
EOT
chmod 755 "$CLIENT_DIR/DEBIAN/postinst"

# Systemd Service faylini yaratamiz
cat <<EOT > "$CLIENT_DIR/etc/systemd/system/vpn-client.service"
[Unit]
Description=Simple VPN Client Service
After=network.target

[Service]
Type=simple
EnvironmentFile=/etc/simple-vpn/client.env
ExecStart=/usr/bin/vpn_client \$SERVER_IP
Restart=always

[Install]
WantedBy=multi-user.target
EOT

# Client .deb faylini yig'amiz
echo "Client .deb paketi yig'ilmoqda..."
dpkg-deb --build "$CLIENT_DIR" simple-vpn-client.deb

# Vaqtincha yaratilgan kataloglarni o'chiramiz
rm -rf "$CLIENT_DIR"

echo "=== MUVAFFAQIYATLI YAKUNLANDI ==="
echo "Yaratilgan paket:"
echo " - simple-vpn-client.deb"
