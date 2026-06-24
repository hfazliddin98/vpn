#include "vpn_common.h"
#include <errno.h>
#include <time.h>

#define MAX_CLIENTS 50
#define CLIENT_TIMEOUT_SEC 300

typedef struct {
    int client_fd;                   // For TCP client socket (-1 for UDP)
    struct sockaddr_in remote_addr;  // Client physical IP/Port
    struct in_addr vpn_ip;           // Assigned VPN IP (e.g. 10.0.0.2)
    unsigned char session_key[AES_KEY_SIZE];
    time_t last_active;
    int is_active;
} vpn_client_t;

vpn_client_t clients[MAX_CLIENTS];

// Allocate VPN IP dynamically based on server VPN IP and Subnet
int allocate_vpn_ip(vpn_config_t *config, struct in_addr *assigned_ip) {
    struct in_addr srv_addr;
    if (inet_pton(AF_INET, config->vpn_ip, &srv_addr) <= 0) {
        return -1;
    }
    uint32_t srv_ip_h = ntohl(srv_addr.s_addr);
    uint32_t mask = ~((1 << (32 - config->vpn_subnet)) - 1);
    uint32_t net_prefix = srv_ip_h & mask;
    uint32_t host_limit = (1 << (32 - config->vpn_subnet)) - 2; // For /24 subnet, this is 254 (10.0.0.254)
    
    // Search for a free IP address
    for (uint32_t host = 2; host <= host_limit; host++) {
        uint32_t candidate_ip_h = net_prefix + host;
        if (candidate_ip_h == srv_ip_h) continue; // Skip server's IP (typically net_prefix + 1)
        
        int used = 0;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].is_active && ntohl(clients[i].vpn_ip.s_addr) == candidate_ip_h) {
                used = 1;
                break;
            }
        }
        if (!used) {
            assigned_ip->s_addr = htonl(candidate_ip_h);
            return 0; // Found free IP
        }
    }
    return -1; // No free IP
}

int main(int argc, char *argv[]) {
    vpn_config_t config;
    
    // Load config from local .env file
    load_env_config(".env", &config);

    char tun_name[IFNAMSIZ];
    strncpy(tun_name, config.tun_interface, IFNAMSIZ - 1);
    tun_name[IFNAMSIZ - 1] = '\0';
    
    int tun_fd, net_fd;
    struct sockaddr_in local_addr;
    char buffer[BUFFER_SIZE];
    int is_tcp = (strcasecmp(config.protocol, "TCP") == 0);

    memset(clients, 0, sizeof(clients));

    printf("=== MULTI-CLIENT VPN SERVER BOSHLANMOQDA (ECDH + AES-256-GCM) ===\n");
    printf("Protokol: %s, Port: %d, Interfeys: %s\n", config.protocol, config.port, tun_name);

    // 1. TUN interfeysini yaratamiz
    tun_fd = tun_alloc(tun_name, IFF_TUN | IFF_NO_PI);
    if (tun_fd < 0) {
        fprintf(stderr, "TUN interfeysini yaratib bo'lmadi: %s\n", tun_name);
        exit(1);
    }
    printf("1. TUN interfeysi yaratildi: %s\n", tun_name);

    // 2. TUN interfeysiga IP manzil biriktiramiz va yoqamiz
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ip addr add %s/%d dev %s", config.vpn_ip, config.vpn_subnet, tun_name);
    if (system(cmd) != 0) {
        fprintf(stderr, "Interfeysga IP berib bo'lmadi.\n");
    }
    snprintf(cmd, sizeof(cmd), "ip link set dev %s up", tun_name);
    if (system(cmd) != 0) {
        fprintf(stderr, "Interfeysni yoqib bo'lmadi.\n");
    }
    printf("2. IP manzil (%s/%d) %s interfeysiga yuklandi.\n", config.vpn_ip, config.vpn_subnet, tun_name);

    // 3. Socket yaratish (UDP yoki TCP)
    if (is_tcp) {
        if ((net_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
            perror("TCP Socket yaratishda xatolik");
            exit(1);
        }
        int opt = 1;
        setsockopt(net_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    } else {
        if ((net_fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
            perror("UDP Socket yaratishda xatolik");
            exit(1);
        }
    }

    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(config.port);

    if (bind(net_fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        perror("Bind xatoligi");
        exit(1);
    }

    if (is_tcp) {
        if (listen(net_fd, 10) < 0) {
            perror("Listen xatoligi");
            exit(1);
        }
        printf("3. TCP Server %d-portda tinglamoqda. Mijozlar ulanishini kutmoqda...\n", config.port);
    } else {
        printf("3. UDP Server %d-portda tinglamoqda. Mijozlar ulanishini kutmoqda...\n", config.port);
    }

    fd_set rd_set;

    while (1) {
        FD_ZERO(&rd_set);
        FD_SET(tun_fd, &rd_set);
        FD_SET(net_fd, &rd_set);
        
        int maxfd = (tun_fd > net_fd) ? tun_fd : net_fd;

        if (is_tcp) {
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (clients[i].is_active && clients[i].client_fd >= 0) {
                    FD_SET(clients[i].client_fd, &rd_set);
                    if (clients[i].client_fd > maxfd) {
                        maxfd = clients[i].client_fd;
                    }
                }
            }
        }

        struct timeval tv;
        tv.tv_sec = 10;
        tv.tv_usec = 0;

        int ret = select(maxfd + 1, &rd_set, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("Select xatoligi");
            break;
        }

        // Periodic timeout checking
        time_t now = time(NULL);
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].is_active) {
                if (now - clients[i].last_active > CLIENT_TIMEOUT_SEC) {
                    char ip_str[64];
                    inet_ntop(AF_INET, &clients[i].vpn_ip, ip_str, sizeof(ip_str));
                    printf("Mijoz vaqti tugadi (timeout): %s (slot %d)\n", ip_str, i);
                    if (clients[i].client_fd >= 0) {
                        close(clients[i].client_fd);
                    }
                    clients[i].is_active = 0;
                }
            }
        }

        if (ret == 0) continue; // Timeout fired, loops again

        // A. TCP listener - Yangi ulanishlar
        if (is_tcp && FD_ISSET(net_fd, &rd_set)) {
            struct sockaddr_in remote_addr;
            socklen_t remote_addr_len = sizeof(remote_addr);
            int client_fd = accept(net_fd, (struct sockaddr *)&remote_addr, &remote_addr_len);
            if (client_fd >= 0) {
                // Perform Handshake synchronously
                unsigned char handshake_buf[36];
                if (recv_packet(client_fd, handshake_buf, sizeof(handshake_buf), 1, NULL, NULL) == 36 &&
                    memcmp(handshake_buf, "HELO", 4) == 0) {
                    
                    unsigned char server_pub[32];
                    EVP_PKEY *our_keypair = generate_dh_keypair(server_pub);
                    if (our_keypair) {
                        unsigned char sess_key[AES_KEY_SIZE];
                        if (derive_session_key(our_keypair, handshake_buf + 4, sess_key) >= 0) {
                            struct in_addr assigned_ip;
                            if (allocate_vpn_ip(&config, &assigned_ip) == 0) {
                                int slot = -1;
                                for (int i = 0; i < MAX_CLIENTS; i++) {
                                    if (!clients[i].is_active) {
                                        slot = i;
                                        break;
                                    }
                                }
                                if (slot != -1) {
                                    clients[slot].client_fd = client_fd;
                                    clients[slot].remote_addr = remote_addr;
                                    clients[slot].vpn_ip = assigned_ip;
                                    memcpy(clients[slot].session_key, sess_key, AES_KEY_SIZE);
                                    clients[slot].last_active = time(NULL);
                                    clients[slot].is_active = 1;
                                    
                                    // Send handshake reply (44 bytes: HELO(4) + PubKey(32) + AssignedIP(4) + Subnet(4))
                                    unsigned char reply_handshake[44];
                                    memcpy(reply_handshake, "HELO", 4);
                                    memcpy(reply_handshake + 4, server_pub, 32);
                                    memcpy(reply_handshake + 36, &assigned_ip.s_addr, 4);
                                    uint32_t subnet_n = htonl(config.vpn_subnet);
                                    memcpy(reply_handshake + 40, &subnet_n, 4);
                                    
                                    send_packet(client_fd, reply_handshake, 44, 1, NULL, 0);
                                    
                                    char ip_str[64];
                                    inet_ntop(AF_INET, &assigned_ip, ip_str, sizeof(ip_str));
                                    printf("TCP: Yangi mijoz ulandi! Physical: %s:%d, VPN IP: %s (slot %d)\n",
                                           inet_ntoa(remote_addr.sin_addr), ntohs(remote_addr.sin_port), ip_str, slot);
                                } else {
                                    printf("TCP: Server to'la. Ulanish rad etildi: %s:%d\n",
                                           inet_ntoa(remote_addr.sin_addr), ntohs(remote_addr.sin_port));
                                    close(client_fd);
                                }
                            } else {
                                printf("TCP: IP manzil tugadi. Ulanish rad etildi: %s:%d\n",
                                       inet_ntoa(remote_addr.sin_addr), ntohs(remote_addr.sin_port));
                                close(client_fd);
                            }
                        } else {
                            close(client_fd);
                        }
                        EVP_PKEY_free(our_keypair);
                    } else {
                        close(client_fd);
                    }
                } else {
                    close(client_fd);
                }
            }
        }

        // B. UDP Socket / Client packet reception
        if (!is_tcp && FD_ISSET(net_fd, &rd_set)) {
            struct sockaddr_in remote_addr;
            socklen_t remote_addr_len = sizeof(remote_addr);
            int len = recv_packet(net_fd, (unsigned char *)buffer, sizeof(buffer), 0, (struct sockaddr *)&remote_addr, &remote_addr_len);
            if (len > 0) {
                if (len == 36 && memcmp(buffer, "HELO", 4) == 0) {
                    // Handshake packet from client
                    unsigned char server_pub[32];
                    EVP_PKEY *our_keypair = generate_dh_keypair(server_pub);
                    if (our_keypair) {
                        unsigned char sess_key[AES_KEY_SIZE];
                        if (derive_session_key(our_keypair, (unsigned char *)buffer + 4, sess_key) >= 0) {
                            struct in_addr assigned_ip;
                            if (allocate_vpn_ip(&config, &assigned_ip) == 0) {
                                int slot = -1;
                                // Check if this client already exists
                                for (int i = 0; i < MAX_CLIENTS; i++) {
                                    if (clients[i].is_active &&
                                        clients[i].remote_addr.sin_addr.s_addr == remote_addr.sin_addr.s_addr &&
                                        clients[i].remote_addr.sin_port == remote_addr.sin_port) {
                                        slot = i;
                                        break;
                                    }
                                }
                                if (slot == -1) {
                                    for (int i = 0; i < MAX_CLIENTS; i++) {
                                        if (!clients[i].is_active) {
                                            slot = i;
                                            break;
                                        }
                                    }
                                }
                                
                                if (slot != -1) {
                                    clients[slot].client_fd = -1;
                                    clients[slot].remote_addr = remote_addr;
                                    clients[slot].vpn_ip = assigned_ip;
                                    memcpy(clients[slot].session_key, sess_key, AES_KEY_SIZE);
                                    clients[slot].last_active = time(NULL);
                                    clients[slot].is_active = 1;
                                    
                                    // Send handshake reply (44 bytes)
                                    unsigned char reply_handshake[44];
                                    memcpy(reply_handshake, "HELO", 4);
                                    memcpy(reply_handshake + 4, server_pub, 32);
                                    memcpy(reply_handshake + 36, &assigned_ip.s_addr, 4);
                                    uint32_t subnet_n = htonl(config.vpn_subnet);
                                    memcpy(reply_handshake + 40, &subnet_n, 4);
                                    
                                    send_packet(net_fd, reply_handshake, 44, 0, (struct sockaddr *)&remote_addr, remote_addr_len);
                                    
                                    char ip_str[64];
                                    inet_ntop(AF_INET, &assigned_ip, ip_str, sizeof(ip_str));
                                    printf("UDP: Handshake yakunlandi! Physical: %s:%d, VPN IP: %s (slot %d)\n",
                                           inet_ntoa(remote_addr.sin_addr), ntohs(remote_addr.sin_port), ip_str, slot);
                                } else {
                                    printf("UDP: Server to'la. Handshake rad etildi.\n");
                                }
                            } else {
                                printf("UDP: IP manzil tugadi. Handshake rad etildi.\n");
                            }
                        }
                        EVP_PKEY_free(our_keypair);
                    }
                } else {
                    // Data packet. Find matching UDP client
                    int slot = -1;
                    for (int i = 0; i < MAX_CLIENTS; i++) {
                        if (clients[i].is_active &&
                            clients[i].remote_addr.sin_addr.s_addr == remote_addr.sin_addr.s_addr &&
                            clients[i].remote_addr.sin_port == remote_addr.sin_port) {
                            slot = i;
                            break;
                        }
                    }
                    if (slot != -1) {
                        clients[slot].last_active = time(NULL);
                        unsigned char plain[BUFFER_SIZE];
                        int plain_len = decrypt_packet((unsigned char *)buffer, len, plain, clients[slot].session_key);
                        if (plain_len < 0) {
                            fprintf(stderr, "UDP: Paket shifrini ochishda xatolik (slot %d)\n", slot);
                        } else {
                            if (write(tun_fd, plain, plain_len) < 0) {
                                perror("TUN interfeysiga yozishda xatolik");
                            }
                        }
                    } else {
                        printf("UDP: Noma'lum mijozdan paket: %s:%d\n",
                               inet_ntoa(remote_addr.sin_addr), ntohs(remote_addr.sin_port));
                    }
                }
            }
        }

        // C. TCP Client data reception
        if (is_tcp) {
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (clients[i].is_active && clients[i].client_fd >= 0 && FD_ISSET(clients[i].client_fd, &rd_set)) {
                    int len = recv_packet(clients[i].client_fd, (unsigned char *)buffer, sizeof(buffer), 1, NULL, NULL);
                    if (len <= 0) {
                        if (len == 0) {
                            printf("TCP: Mijoz ulanishni uzdi (slot %d)\n", i);
                        } else {
                            perror("recv_packet xatoligi");
                        }
                        close(clients[i].client_fd);
                        clients[i].is_active = 0;
                    } else {
                        clients[i].last_active = time(NULL);
                        unsigned char plain[BUFFER_SIZE];
                        int plain_len = decrypt_packet((unsigned char *)buffer, len, plain, clients[i].session_key);
                        if (plain_len < 0) {
                            fprintf(stderr, "TCP: Paket shifrini ochishda xatolik (slot %d)\n", i);
                            continue;
                        }
                        if (write(tun_fd, plain, plain_len) < 0) {
                            perror("TUN interfeysiga yozishda xatolik");
                        }
                    }
                }
            }
        }

        // D. TUN interfeysidan ma'lumot kelsa (Tizimdan chiquvchi trafik) -> Mijozlarga yo'naltirish
        if (FD_ISSET(tun_fd, &rd_set)) {
            int len = read(tun_fd, buffer, sizeof(buffer));
            if (len < 0) {
                perror("TUN interfeysidan o'qishda xatolik");
                continue;
            }

            if (len >= 20 && (buffer[0] >> 4) == 4) { // IPv4 packet check
                struct in_addr dest_ip;
                memcpy(&dest_ip, buffer + 16, 4); // Destination IP address offset is 16
                
                int found = 0;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].is_active && clients[i].vpn_ip.s_addr == dest_ip.s_addr) {
                        unsigned char encrypted[BUFFER_SIZE];
                        int enc_len = encrypt_packet((unsigned char *)buffer, len, encrypted, clients[i].session_key);
                        if (enc_len > 0) {
                            if (is_tcp) {
                                send_packet(clients[i].client_fd, encrypted, enc_len, 1, NULL, 0);
                            } else {
                                send_packet(net_fd, encrypted, enc_len, 0, (struct sockaddr *)&clients[i].remote_addr, sizeof(clients[i].remote_addr));
                            }
                        }
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    char ip_str[64];
                    inet_ntop(AF_INET, &dest_ip, ip_str, sizeof(ip_str));
                    // Dynamic client tracking: print only if destination matches subnet (skip multicast/broadcast noisy logs)
                    struct in_addr srv_addr;
                    inet_pton(AF_INET, config.vpn_ip, &srv_addr);
                    uint32_t srv_ip_h = ntohl(srv_addr.s_addr);
                    uint32_t mask = ~((1 << (32 - config.vpn_subnet)) - 1);
                    if ((ntohl(dest_ip.s_addr) & mask) == (srv_ip_h & mask)) {
                        printf("TUN: Mijoz topilmadi VPN IP: %s uchun\n", ip_str);
                    }
                }
            }
        }
    }

    // Clean up
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].is_active && clients[i].client_fd >= 0) {
            close(clients[i].client_fd);
        }
    }
    close(tun_fd);
    close(net_fd);
    return 0;
}
