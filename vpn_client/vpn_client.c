#include "vpn_common.h"
#include <errno.h>

int main(int argc, char *argv[]) {
    vpn_config_t config;
    
    // Load config from local .env file
    load_env_config(".env", &config);

    // If SERVER_IP is passed via command line, overwrite the .env value
    if (argc >= 2) {
        strncpy(config.server_ip, argv[1], sizeof(config.server_ip) - 1);
        config.server_ip[sizeof(config.server_ip) - 1] = '\0';
    }

    char tun_name[IFNAMSIZ];
    strncpy(tun_name, config.tun_interface, IFNAMSIZ - 1);
    tun_name[IFNAMSIZ - 1] = '\0';
    
    int tun_fd, net_fd;
    struct sockaddr_in server_addr;
    socklen_t server_addr_len = sizeof(server_addr);
    char buffer[BUFFER_SIZE];
    int is_tcp = (strcasecmp(config.protocol, "TCP") == 0);
    unsigned char session_key[AES_KEY_SIZE];

    printf("=== VPN MIJOZ (CLIENT) BOSHLANMOQDA (ECDH + AES-256-GCM) ===\n");
    printf("Server: %s:%d, Protokol: %s, Interfeys: %s\n", config.server_ip, config.port, config.protocol, tun_name);

    // 1. TUN interfeysini yaratamiz
    tun_fd = tun_alloc(tun_name, IFF_TUN | IFF_NO_PI);
    if (tun_fd < 0) {
        fprintf(stderr, "TUN interfeysini yaratib bo'lmadi: %s\n", tun_name);
        exit(1);
    }
    printf("1. TUN interfeysi yaratildi: %s\n", tun_name);

    // 2. Socket yaratamiz (TCP yoki UDP)
    if (is_tcp) {
        if ((net_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
            perror("TCP Socket yaratishda xatolik");
            exit(1);
        }
    } else {
        if ((net_fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
            perror("UDP Socket yaratishda xatolik");
            exit(1);
        }
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(config.port);
    if (inet_pton(AF_INET, config.server_ip, &server_addr.sin_addr) <= 0) {
        perror("Server IP manzili noto'g'ri");
        exit(1);
    }

    if (is_tcp) {
        printf("3. Serverga bog'lanish (TCP)... \n");
        if (connect(net_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
            perror("Connect xatoligi");
            exit(1);
        }
        printf("Bog'lanish muvaffaqiyatli! Handshake boshlanmoqda...\n");
    } else {
        printf("3. UDP Socket yaratildi.\n");
    }

    // 4. Handshake start
    unsigned char client_pub[32];
    EVP_PKEY *our_keypair = generate_dh_keypair(client_pub);
    if (!our_keypair) {
        fprintf(stderr, "Client DH keypair yaratib bo'lmadi.\n");
        exit(1);
    }

    unsigned char handshake_packet[36];
    memcpy(handshake_packet, "HELO", 4);
    memcpy(handshake_packet + 4, client_pub, 32);

    printf("4. Serverga Key Exchange (handshake) paketi yuborilmoqda...\n");
    if (send_packet(net_fd, handshake_packet, 36, is_tcp, (struct sockaddr *)&server_addr, server_addr_len) != 36) {
        perror("Handshake yuborishda xatolik");
        exit(1);
    }

    // UDP/TCP loop for handshake response (44 bytes expected: HELO(4) + PubKey(32) + IP(4) + Subnet(4))
    unsigned char recv_buf[44];
    int retry = 0;
    while (1) {
        if (is_tcp) {
            if (recv_packet(net_fd, recv_buf, sizeof(recv_buf), 1, NULL, NULL) == 44 &&
                memcmp(recv_buf, "HELO", 4) == 0) {
                break;
            }
            fprintf(stderr, "Serverdan xato handshake javobi olindi.\n");
            exit(1);
        } else {
            // Set socket timeout for UDP handshake to retry if lost
            struct timeval tv;
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            setsockopt(net_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            int len = recv_packet(net_fd, recv_buf, sizeof(recv_buf), 0, NULL, NULL);
            if (len == 44 && memcmp(recv_buf, "HELO", 4) == 0) {
                // Clear timeout for normal operation
                tv.tv_sec = 0;
                tv.tv_usec = 0;
                setsockopt(net_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                break;
            }

            if (retry++ > 5) {
                fprintf(stderr, "Serverdan javob olinmadi. Shaxsiy VPN to'xtatildi.\n");
                exit(1);
            }
            printf("Qayta urinish (%d)... Handshake paketi yuborilmoqda...\n", retry);
            send_packet(net_fd, handshake_packet, 36, 0, (struct sockaddr *)&server_addr, server_addr_len);
        }
    }

    if (derive_session_key(our_keypair, recv_buf + 4, session_key) < 0) {
        fprintf(stderr, "Session key hisoblab bo'lmadi.\n");
        EVP_PKEY_free(our_keypair);
        exit(1);
    }
    EVP_PKEY_free(our_keypair);

    // Extract assigned IP and Subnet
    struct in_addr assigned_ip;
    memcpy(&assigned_ip.s_addr, recv_buf + 36, 4);
    uint32_t subnet_n;
    memcpy(&subnet_n, recv_buf + 40, 4);
    int subnet = ntohl(subnet_n);

    char assigned_ip_str[64];
    inet_ntop(AF_INET, &assigned_ip, assigned_ip_str, sizeof(assigned_ip_str));
    printf("Serverdan VPN IP manzil ajratildi: %s/%d\n", assigned_ip_str, subnet);

    // Configure TUN interface dynamically
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ip addr add %s/%d dev %s", assigned_ip_str, subnet, tun_name);
    if (system(cmd) != 0) {
        fprintf(stderr, "Interfeysga IP berib bo'lmadi.\n");
    }
    snprintf(cmd, sizeof(cmd), "ip link set dev %s up", tun_name);
    if (system(cmd) != 0) {
        fprintf(stderr, "Interfeysni yoqib bo'lmadi.\n");
    }
    printf("5. IP manzil (%s/%d) %s interfeysiga yuklandi va yoqildi.\n", assigned_ip_str, subnet, tun_name);

    printf("Key Exchange muvaffaqiyatli yakunlandi. Shifrlangan VPN faollashdi. Trafik yo'naltirilmoqda...\n");

    int maxfd = (tun_fd > net_fd) ? tun_fd : net_fd;
    fd_set rd_set;

    while (1) {
        FD_ZERO(&rd_set);
        FD_SET(tun_fd, &rd_set);
        FD_SET(net_fd, &rd_set);

        int ret = select(maxfd + 1, &rd_set, NULL, NULL, NULL);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("Select xatoligi");
            break;
        }

        // A. Serverdan ma'lumot kelsa:
        if (FD_ISSET(net_fd, &rd_set)) {
            int len = recv_packet(net_fd, (unsigned char *)buffer, sizeof(buffer), is_tcp, NULL, NULL);
            if (len < 0) {
                perror("recv_packet xatoligi");
                continue;
            }
            if (len == 0 && is_tcp) {
                printf("Server TCP ulanishni uzdi.\n");
                break;
            }

            // Normal packet handling
            unsigned char plain[BUFFER_SIZE];
            int plain_len = decrypt_packet((unsigned char *)buffer, len, plain, session_key);
            if (plain_len < 0) {
                fprintf(stderr, "Paket shifrini ochishda xatolik (autentifikatsiya xatosi)\n");
                continue;
            }

            if (write(tun_fd, plain, plain_len) < 0) {
                perror("TUN interfeysiga yozishda xatolik");
            }
        }

        // B. TUN interfeysidan ma'lumot kelsa (Tizimdan chiquvchi trafik):
        if (FD_ISSET(tun_fd, &rd_set)) {
            int len = read(tun_fd, buffer, sizeof(buffer));
            if (len < 0) {
                perror("TUN interfeysidan o'qishda xatolik");
                continue;
            }

            unsigned char encrypted[BUFFER_SIZE];
            int enc_len = encrypt_packet((unsigned char *)buffer, len, encrypted, session_key);
            if (enc_len < 0) {
                fprintf(stderr, "Paketni shifrlashda xatolik\n");
                continue;
            }

            if (send_packet(net_fd, encrypted, enc_len, is_tcp, (struct sockaddr *)&server_addr, server_addr_len) < 0) {
                perror("send_packet xatoligi");
            }
        }
    }

    close(tun_fd);
    close(net_fd);
    return 0;
}
