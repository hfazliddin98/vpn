# C tilida yozilgan noldan VPN (Virtual Private Network)

Ushbu loyiha Linux operatsion tizimida virtual TUN interfeyslari hamda UDP socket yordamida ishlaydigan sodda client-server VPN loyihasidir. Loyiha faqat C tili va standart POSIX kutubxonalaridan foydalanib yozilgan.

## Loyiha tarkibi
* [vpn_common.h](file:///D:/github/vpn/vpn_common.h) - TUN interfeysini sozlash va oddiy XOR shifrlash funksiyalarini o'z ichiga olgan umumiy kutubxona.
* [vpn_server.c](file:///D:/github/vpn/vpn_server.c) - VPN server qismi (trafigini qabul qilib, TUN interfeysiga yo'naltiradi).
* [vpn_client.c](file:///D:/github/vpn/vpn_client.c) - VPN mijoz qismi (tizim trafigini TUN orqali serverga yo'naltiradi).
* [Makefile](file:///D:/github/vpn/Makefile) - Loyihani kompilatsiya qilish uchun ishlatiladigan fayl.
* [build_deb.sh](file:///D:/github/vpn/build_deb.sh) - Dasturni `.deb` paketlarga qadoqlash uchun avtomatlashtirilgan shell skript.

---

## Kompilatsiya qilish (Kompilyatsiya)
Oddiy kompilatsiya qilish uchun terminalda quyidagi buyruqni bering:
```bash
make
```
Bu buyruq `vpn_server` va `vpn_client` nomli ikkita ishga tushuvchi faylni yaratadi.

Kompilatsiya qilingan fayllarni tozalash uchun:
```bash
make clean
```

---

## .deb Paketlarni Yaratish (Debian/Ubuntu)
VPN dasturini tizim xizmati (systemd service) sifatida boshqarish va oson o'rnatish uchun uni `.deb` paketlarga qadoqlashimiz mumkin.

1. Paketlash skriptiga ruxsat beramiz:
   ```bash
   chmod +x build_deb.sh
   ```
2. Skriptni ishga tushiramiz:
   ```bash
   ./build_deb.sh
   ```
Skript quyidagi ikkita paketni yaratadi:
* `simple-vpn-server.deb` — VPN Server uchun paket.
* `simple-vpn-client.deb` — VPN Client (Mijoz) uchun paket.

---

## O'rnatish va Tizim Xizmati (Service) Sifatida Ishga Tushirish

### A. VPN Serverni o'rnatish (Serverda)
1. `.deb` paketni o'rnating:
   ```bash
   sudo dpkg -i simple-vpn-server.deb
   ```
2. Xizmatni yoqing va ishga tushiring:
   ```bash
   sudo systemctl enable vpn-server
   sudo systemctl start vpn-server
   ```
3. Xizmat holatini tekshirish:
   ```bash
   sudo systemctl status vpn-server
   ```

### B. VPN Clientni o'rnatish (Clientda)
1. `.deb` paketni o'rnating:
   ```bash
   sudo dpkg -i simple-vpn-client.deb
   ```
2. Server IP manzilini sozlang:
   `/etc/simple-vpn/client.env` faylini ochib, `SERVER_IP` o'zgaruvchisiga o'z serveringiz IP manzilini yozing:
   ```env
   SERVER_IP=185.243.111.22
   ```
3. Xizmatni yoqing va ishga tushiring:
   ```bash
   sudo systemctl enable vpn-client
   sudo systemctl start vpn-client
   ```
4. Xizmat holatini tekshirish:
   ```bash
   sudo systemctl status vpn-client
   ```

---

## Tarmoqni tekshirish (Ping)
Ulanish muvaffaqiyatli o'rnatilgandan so'ng, siz tunnel orqali aloqani tekshirishingiz mumkin:

* Serverdan clientga ping yuborish:
  ```bash
  ping 10.0.0.2
  ```
* Clientdan serverga ping yuborish:
  ```bash
  ping 10.0.0.1
  ```

---

## Internetga chiquvchi trafikni server orqali yo'naltirish (NAT / Masquerading)
Mijoz internet saytlariga server orqali kirishi uchun serverda IP-forwarding va NAT qoidalarini sozlash kerak bo'ladi.

1. **Serverda paketlarni yo'naltirishni yoqing**:
   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   ```

2. **Serverning tashqi interfeysi (masalan `eth0`) orqali NAT ni sozlang**:
   ```bash
   sudo iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
   sudo iptables -A FORWARD -i tun0 -o eth0 -j ACCEPT
   sudo iptables -A FORWARD -i eth0 -o tun0 -m state --state ESTABLISHED,RELATED -j ACCEPT
   ```

3. **Mijoz tomonda barcha trafikni VPN tunneliga yo'naltiring (Default Gateway)**:
   ```bash
   # Server IP-manziliga boradigan yo'lni saqlab qolamiz (uzilik bo'lmasligi uchun)
   sudo ip route add <SERVER_IP> via <MAHALLIY_GATEWAY> dev <MAHALLIY_INTERFEYS>
   
   # Standart gatewayni o'chiramiz va yangisini tun0 ga yo'naltiramiz
   sudo ip route del default
   sudo ip route add default via 10.0.0.1 dev tun0
   ```
