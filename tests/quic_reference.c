// A separate OpenSSL 3.5 server. The native Bhash test executable only
// links the Bhash library, so it cannot accidentally use this implementation.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET udp_socket;
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef int (*select_cb)(SSL *, const unsigned char **, unsigned char *,
                         const unsigned char *, unsigned int, void *);
extern const SSL_METHOD *OSSL_QUIC_server_method(void);
extern SSL_CTX *SSL_CTX_new(const SSL_METHOD *);
extern void SSL_CTX_free(SSL_CTX *);
extern void SSL_CTX_set_alpn_select_cb(SSL_CTX *, select_cb, void *);
extern void SSL_CTX_set_msg_callback(SSL_CTX *,
    void (*)(int, int, int, const void *, size_t, SSL *, void *));
extern const char *SSL_get0_group_name(SSL *);
#define SSL3_RT_HANDSHAKE 22
#define SSL3_MT_CLIENT_HELLO 1
#define SSL3_MT_NEWSESSION_TICKET 4
extern int SSL_CTX_use_certificate_chain_file(SSL_CTX *, const char *);
extern int SSL_CTX_use_PrivateKey_file(SSL_CTX *, const char *, int);
extern int SSL_CTX_set_ciphersuites(SSL_CTX *, const char *);
extern long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
#define SSL_CTX_set1_groups_list(ctx, names) SSL_CTX_ctrl(ctx, 92, 0, (void *)(names))
extern SSL *SSL_new_listener(SSL_CTX *, uint64_t);
extern int SSL_set_fd(SSL *, int);
extern int SSL_listen(SSL *);
extern SSL *SSL_accept_connection(SSL *, uint64_t);
extern int SSL_read(SSL *, void *, int);
extern int SSL_write(SSL *, const void *, int);
extern int SSL_stream_conclude(SSL *, uint64_t);
extern int SSL_shutdown(SSL *);
extern void SSL_free(SSL *);
#define SSL_FILETYPE_PEM 1
#define SSL_TLSEXT_ERR_OK 0
#define SSL_TLSEXT_ERR_ALERT_FATAL 2
#else
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
typedef int udp_socket;
#define INVALID_SOCKET (-1)
#define closesocket close
#endif

static int fail(int line) {
    fprintf(stderr, "OpenSSL QUIC reference failed at line %d\n", line);
#ifndef _WIN32
    ERR_print_errors_fp(stderr);
#endif
    return 1;
}
#define CHECK(test) do { if (!(test)) return fail(__LINE__); } while (0)

// Count TLS ClientHellos, independently of QUIC packet retransmissions.
static unsigned client_hellos;
static unsigned tickets;

static void observe_handshake(int sent, int version, int type, const void *message,
                              size_t size, SSL *ssl, void *arg) {
    (void)version;
    (void)ssl;
    (void)arg;
    if (type != SSL3_RT_HANDSHAKE || !size) return;
    unsigned char kind = ((const unsigned char *)message)[0];
    if (!sent && kind == SSL3_MT_CLIENT_HELLO) ++client_hellos;
    if (sent && kind == SSL3_MT_NEWSESSION_TICKET) ++tickets;
}

static int select_protocol(SSL *ssl, const unsigned char **out, unsigned char *length,
                           const unsigned char *in, unsigned int size, void *arg) {
    (void)ssl;
    (void)arg;
    if (size != 11 || in[0] != 10 || memcmp(in + 1, "bhash-test", 10))
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = in + 1;
    *length = 10;
    return SSL_TLSEXT_ERR_OK;
}

int main(int argc, char **argv) {
    CHECK(argc == 3 || argc == 4 || (argc == 5 && !strcmp(argv[4], "drop")));
#ifdef _WIN32
    WSADATA ws;
    CHECK(!WSAStartup(MAKEWORD(2,2), &ws));
#endif
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    CHECK(ctx && SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256"));
    CHECK(SSL_CTX_set1_groups_list(ctx, argc >= 4 ? argv[3] : "X25519"));
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, argv[1]));
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, argv[2], SSL_FILETYPE_PEM));
    SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    SSL_CTX_set_msg_callback(ctx, observe_handshake);
    udp_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(fd != INVALID_SOCKET);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t length = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &length) == 0);
    if (argc == 5) {
        // Drop the first Initial on the real socket before OpenSSL can acknowledge it.
        printf("%d\n", (int)ntohs(addr.sin_port));
        fflush(stdout);
        char packet[2048];
        CHECK(recvfrom(fd, packet, sizeof(packet), 0, NULL, NULL) == 1200);
    }
    SSL *listener = SSL_new_listener(ctx, 0);
    CHECK(listener && SSL_set_fd(listener, (int)fd) && SSL_listen(listener));
    if (argc != 5) {
        printf("%d\n", (int)ntohs(addr.sin_port));
        fflush(stdout);
    }
    SSL *conn = SSL_accept_connection(listener, 0);
    CHECK(conn);
    char buf[64];
    CHECK(SSL_read(conn, buf, sizeof(buf)) == 11 && !memcmp(buf, "bhash-quic\n", 11));
    const char *group = SSL_get0_group_name(conn);
    CHECK(group);
    fprintf(stderr, "Group: %s\nClientHellos: %u\nTickets: %u\n", group, client_hellos, tickets);
    CHECK(SSL_write(conn, "openssl-quic\n", 13) == 13);
    CHECK(SSL_stream_conclude(conn, 0));
    CHECK(SSL_shutdown(conn) >= 0);
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    closesocket(fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
