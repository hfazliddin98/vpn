#ifndef VPN_COMMON_H
#define VPN_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <ctype.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#define BUFFER_SIZE 4096

#define AES_KEY_SIZE 32
#define AES_IV_SIZE 12
#define AES_TAG_SIZE 16

// Trim whitespace from string
char *trim(char *str) {
    char *end;
    while(isspace((unsigned char)*str)) str++;
    if(*str == 0) return str;
    end = str + strlen(str) - 1;
    while(end > str && isspace((unsigned char)*end)) end--;
    end[1] = '\0';
    return str;
}

// Simple configuration structure
typedef struct {
    char server_ip[64];
    int port;
    char protocol[16];
    char tun_interface[IFNAMSIZ];
    char vpn_ip[64];
    int vpn_subnet;
} vpn_config_t;

// Parse configuration from .env file
void load_env_config(const char *filepath, vpn_config_t *config) {
    // Set default values first
    strcpy(config->server_ip, "127.0.0.1");
    config->port = 55555;
    strcpy(config->protocol, "UDP");
    strcpy(config->tun_interface, "tun0");
    strcpy(config->vpn_ip, "10.0.0.1");
    config->vpn_subnet = 24;

    FILE *file = fopen(filepath, "r");
    if (!file) {
        file = fopen("/etc/simple-vpn/vpn.env", "r");
    }
    
    if (file) {
        char line[256];
        while (fgets(line, sizeof(line), file)) {
            char *comment = strchr(line, '#');
            if (comment) *comment = '\0';
            char *trimmed = trim(line);
            if (strlen(trimmed) == 0) continue;
            char *eq = strchr(trimmed, '=');
            if (!eq) continue;
            *eq = '\0';
            char *key = trim(trimmed);
            char *value = trim(eq + 1);
            
            if (strcmp(key, "SERVER_IP") == 0) {
                strcpy(config->server_ip, value);
            } else if (strcmp(key, "PORT") == 0) {
                config->port = atoi(value);
            } else if (strcmp(key, "PROTOCOL") == 0) {
                strcpy(config->protocol, value);
            } else if (strcmp(key, "TUN_INTERFACE") == 0) {
                strcpy(config->tun_interface, value);
            } else if (strcmp(key, "VPN_IP") == 0) {
                strcpy(config->vpn_ip, value);
            } else if (strcmp(key, "VPN_SUBNET") == 0) {
                config->vpn_subnet = atoi(value);
            }
        }
        fclose(file);
    } else {
        printf("Konfiguratsiya fayli topilmadi (%s yoki /etc/simple-vpn/vpn.env). Standart sozlamalardan foydalaniladi.\n", filepath);
    }

    // Override with environment variables if present
    char *env_val;
    env_val = getenv("SERVER_IP");
    if (env_val) {
        strncpy(config->server_ip, env_val, sizeof(config->server_ip) - 1);
        config->server_ip[sizeof(config->server_ip) - 1] = '\0';
    }

    env_val = getenv("PORT");
    if (env_val) config->port = atoi(env_val);

    env_val = getenv("PROTOCOL");
    if (env_val) {
        strncpy(config->protocol, env_val, sizeof(config->protocol) - 1);
        config->protocol[sizeof(config->protocol) - 1] = '\0';
    }

    env_val = getenv("TUN_INTERFACE");
    if (env_val) {
        strncpy(config->tun_interface, env_val, sizeof(config->tun_interface) - 1);
        config->tun_interface[sizeof(config->tun_interface) - 1] = '\0';
    }

    env_val = getenv("VPN_IP");
    if (env_val) {
        strncpy(config->vpn_ip, env_val, sizeof(config->vpn_ip) - 1);
        config->vpn_ip[sizeof(config->vpn_ip) - 1] = '\0';
    }

    env_val = getenv("VPN_SUBNET");
    if (env_val) config->vpn_subnet = atoi(env_val);
}

// TUN interface allocation
int tun_alloc(char *dev, int flags) {
    struct ifreq ifr;
    int fd, err;
    const char *clonedev = "/dev/net/tun";

    if ((fd = open(clonedev, O_RDWR)) < 0) {
        perror("TUN drayverini ochib bo'lmadi");
        return fd;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = flags;

    if (*dev) {
        strncpy(ifr.ifr_name, dev, IFNAMSIZ);
    }

    if ((err = ioctl(fd, TUNSETIFF, (void *) &ifr)) < 0) {
        perror("TUNSETIFF ioctl xatolik");
        close(fd);
        return err;
    }

    strcpy(dev, ifr.ifr_name);
    return fd;
}

// AES-256-GCM encryption
int aes_gcm_encrypt(const unsigned char *plaintext, int plaintext_len,
                    const unsigned char *key, const unsigned char *iv,
                    unsigned char *ciphertext, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int ciphertext_len;

    if (!(ctx = EVP_CIPHER_CTX_new()))
        return -1;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES_IV_SIZE, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AES_TAG_SIZE, tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}

// AES-256-GCM decryption
int aes_gcm_decrypt(const unsigned char *ciphertext, int ciphertext_len,
                    const unsigned char *tag, const unsigned char *key,
                    const unsigned char *iv, unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;
    int ret;

    if (!(ctx = EVP_CIPHER_CTX_new()))
        return -1;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES_IV_SIZE, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES_TAG_SIZE, (void *)tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    ret = EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ret > 0) {
        plaintext_len += len;
        return plaintext_len;
    } else {
        return -1;
    }
}

// Encrypt whole packet using the negotiated session key
int encrypt_packet(const unsigned char *plain, int plain_len, unsigned char *out_packet, const unsigned char *key) {
    unsigned char iv[AES_IV_SIZE];
    unsigned char tag[AES_TAG_SIZE];
    
    if (RAND_bytes(iv, AES_IV_SIZE) != 1) {
        return -1;
    }

    memcpy(out_packet, iv, AES_IV_SIZE);

    int cipher_len = aes_gcm_encrypt(plain, plain_len, key, iv, out_packet + AES_IV_SIZE, tag);
    if (cipher_len < 0) {
        return -1;
    }

    memcpy(out_packet + AES_IV_SIZE + cipher_len, tag, AES_TAG_SIZE);

    return AES_IV_SIZE + cipher_len + AES_TAG_SIZE;
}

// Decrypt packet using the negotiated session key
int decrypt_packet(const unsigned char *packet, int packet_len, unsigned char *out_plain, const unsigned char *key) {
    if (packet_len < AES_IV_SIZE + AES_TAG_SIZE) {
        return -1;
    }

    unsigned char iv[AES_IV_SIZE];
    unsigned char tag[AES_TAG_SIZE];
    
    memcpy(iv, packet, AES_IV_SIZE);
    memcpy(tag, packet + packet_len - AES_TAG_SIZE, AES_TAG_SIZE);

    int cipher_len = packet_len - AES_IV_SIZE - AES_TAG_SIZE;
    const unsigned char *ciphertext = packet + AES_IV_SIZE;

    return aes_gcm_decrypt(ciphertext, cipher_len, tag, key, iv, out_plain);
}

// Generate X25519 key pair, extract public key bytes
EVP_PKEY *generate_dh_keypair(unsigned char *pub_key_bytes) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!pctx) return NULL;
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);

    size_t pub_len = 32;
    if (EVP_PKEY_get_raw_public_key(pkey, pub_key_bytes, &pub_len) <= 0) {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    return pkey;
}

// Derive session key
int derive_session_key(EVP_PKEY *our_pkey, const unsigned char *peer_pub_bytes, unsigned char *session_key) {
    EVP_PKEY *peer_pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub_bytes, 32);
    if (!peer_pkey) return -1;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(our_pkey, NULL);
    if (!ctx) {
        EVP_PKEY_free(peer_pkey);
        return -1;
    }
    if (EVP_PKEY_derive_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        return -1;
    }
    if (EVP_PKEY_derive_set_peer(ctx, peer_pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        return -1;
    }

    size_t secret_len = 0;
    if (EVP_PKEY_derive(ctx, NULL, &secret_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        return -1;
    }

    unsigned char *secret = malloc(secret_len);
    if (EVP_PKEY_derive(ctx, secret, &secret_len) <= 0) {
        free(secret);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        return -1;
    }

    // SHA-256 for key derivation (KDF)
    unsigned int md_len;
    if (EVP_Digest(secret, secret_len, session_key, &md_len, EVP_sha256(), NULL) <= 0) {
        free(secret);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer_pkey);
        return -1;
    }

    free(secret);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer_pkey);
    return 0;
}

// Send packet (handles UDP vs TCP)
int send_packet(int sock_fd, const unsigned char *buf, int len, int is_tcp, const struct sockaddr *addr, socklen_t addr_len) {
    if (is_tcp) {
        unsigned short n_len = htons(len);
        if (send(sock_fd, &n_len, 2, 0) != 2) return -1;
        if (send(sock_fd, buf, len, 0) != len) return -1;
        return len;
    } else {
        return sendto(sock_fd, buf, len, 0, addr, addr_len);
    }
}

// Receive packet (handles UDP vs TCP)
int recv_packet(int sock_fd, unsigned char *buf, int max_len, int is_tcp, struct sockaddr *addr, socklen_t *addr_len) {
    if (is_tcp) {
        unsigned short n_len;
        int r = recv(sock_fd, &n_len, 2, MSG_WAITALL);
        if (r <= 0) return r;
        int len = ntohs(n_len);
        if (len > max_len) return -1;
        r = recv(sock_fd, buf, len, MSG_WAITALL);
        if (r <= 0) return r;
        return r;
    } else {
        return recvfrom(sock_fd, buf, max_len, 0, addr, addr_len);
    }
}

#endif // VPN_COMMON_H
