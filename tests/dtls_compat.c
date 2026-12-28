#define _POSIX_C_SOURCE 200809L
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET udp_socket;
#else
#include <arpa/inet.h>
#include <sys/select.h>
#include <unistd.h>
typedef int udp_socket;
#define INVALID_SOCKET (-1)
#define closesocket close
#endif
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static SSL *endpoint(int server, int rsa, const char *host) {
    SSL_CTX *ctx = SSL_CTX_new(server ? DTLS_server_method() : DTLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519:P-256"));
    assert(SSL_CTX_set_cipher_list(ctx, rsa ? "ECDHE-RSA-AES128-GCM-SHA256" :
                                            "ECDHE-ECDSA-AES128-GCM-SHA256"));
    if (server) {
        assert(SSL_CTX_use_certificate_chain_file(ctx, rsa ? "compat-site.pem" : "compat-chain.pem"));
        assert(SSL_CTX_use_PrivateKey_file(ctx, rsa ? "compat-site.key" : "compat-key.pem", SSL_FILETYPE_PEM));
        assert(SSL_CTX_check_private_key(ctx));
    } else {
        assert(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    assert(ssl && SSL_is_dtls(ssl) && !SSL_is_quic(ssl));
    if (!server) {
        assert(SSL_set1_host(ssl, host));
        assert(SSL_set_tlsext_host_name(ssl, host));
    }
    return ssl;
}

static int wants_io(SSL *ssl, int result) {
    int error = SSL_get_error(ssl, result);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static void check_handshake(SSL *ssl, int client, int rsa) {
    assert(SSL_is_init_finished(ssl) && SSL_version(ssl) == DTLS1_2_VERSION);
    assert(!strcmp(SSL_get_version(ssl), "DTLSv1.2"));
    assert(!strcmp(SSL_get_cipher_name(ssl), rsa ? "ECDHE-RSA-AES128-GCM-SHA256" :
                                                  "ECDHE-ECDSA-AES128-GCM-SHA256"));
    if (client) {
        assert(SSL_get_verify_result(ssl) == X509_V_OK);
        assert(SSL_get0_peer_certificate(ssl) && SSL_get0_verified_chain(ssl));
    }
}

static void pair(SSL *client, SSL *server, BIO **a, BIO **b) {
    assert(BIO_new_bio_dgram_pair(a, 4096, b, 4096));
    SSL_set_bio(client, *a, *a);
    SSL_set_bio(server, *b, *b);
    assert(SSL_get_rbio(client) == *a && SSL_get_wbio(server) == *b);
}

static void connect_pair(SSL *client, SSL *server) {
    for (int i = 0; i < 32; ++i) {
        int result = SSL_connect(client);
        assert(result == 1 || wants_io(client, result));
        result = SSL_accept(server);
        assert(result == 1 || wants_io(server, result));
        if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) return;
    }
    abort();
}

#ifdef BHASH_OPENSSL_SSL_H
static void wait_timer(struct timeval tv) {
#ifdef _WIN32
    Sleep((DWORD)(tv.tv_sec * 1000 + tv.tv_usec / 1000 + 20));
#else
    struct timespec delay = {tv.tv_sec, tv.tv_usec * 1000L};
    assert(nanosleep(&delay, NULL) == 0);
#endif
}

static void drop_hello(SSL *client, BIO *receiver) {
    unsigned char first[1200], retry[1200];
    struct timeval tv;
    int infinite = 0;
    assert(!DTLSv1_get_timeout(client, &tv));
    assert(wants_io(client, SSL_connect(client)) && BIO_should_read(SSL_get_rbio(client)));
    int n = BIO_read(receiver, first, sizeof(first));
    assert(n > 25 && first[0] == 22 && first[13] == 1);
    assert(SSL_get_event_timeout(client, &tv, &infinite) && !infinite);
    assert(DTLSv1_get_timeout(client, &tv) && tv.tv_sec <= 1);
    assert(!DTLSv1_handle_timeout(client) && !BIO_pending(receiver));
    wait_timer(tv);
    assert(DTLSv1_handle_timeout(client) == 1);
    assert(BIO_read(receiver, retry, sizeof(retry)) == n);
    assert(memcmp(first + 5, retry + 5, 6) && !memcmp(first + 13, retry + 13, (size_t)n - 13));
    assert(BIO_write(SSL_get_wbio(client), retry, n) == n);
}

static void packet_tests(SSL *client, SSL *server, BIO *a, BIO *b) {
    unsigned char wire[4096], received[512];
    assert(DTLS_get_data_mtu(client) == 475 && DTLS_get_data_mtu(server) == 475);
    assert(SSL_write(client, "payload", 7) == 7);
    int n = BIO_read(b, wire, sizeof(wire));
    assert(n == 44 && wire[0] == 23);
    assert(BIO_write(a, wire, n) == n && SSL_handle_events(server));
    assert(SSL_pending(server) == 7 && SSL_peek(server, received, 3) == 3);
    assert(SSL_pending(server) == 7 && SSL_read(server, received, sizeof(received)) == 7);
    assert(!memcmp(received, "payload", 7));
    assert(BIO_write(a, wire, n) == n && SSL_handle_events(server) && !SSL_pending(server));
    assert(SSL_write(client, "next", 4) == 4);
    n = BIO_read(b, wire, sizeof(wire));
    assert(n == 41);
    wire[n - 1] ^= 1;
    assert(BIO_write(a, wire, n) == n && SSL_handle_events(server) && !SSL_pending(server));
    wire[n - 1] ^= 1;
    assert(BIO_write(a, wire, n) == n && SSL_read(server, received, sizeof(received)) == 4);
    assert(!memcmp(received, "next", 4));

    // Fill the pair before sending. A retry must deliver exactly one record.
    memset(wire, 0, sizeof(wire));
    assert(BIO_write(a, wire, 3900) == 3900);
    char message[475] = {1};
    int result = SSL_write(client, message, sizeof(message));
    assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_WRITE && BIO_should_write(a));
    assert(BIO_read(b, wire, sizeof(wire)) == 3900);
    assert(SSL_handle_events(client) && SSL_write(client, message, sizeof(message)) == sizeof(message));
    assert(SSL_read(server, received, sizeof(received)) == sizeof(message));
    assert(!memcmp(received, message, sizeof(message)) && !BIO_pending(b));
}
#endif

static void memory_test(void) {
    SSL *client = endpoint(0, 0, "server.example.test"), *server = endpoint(1, 0, NULL);
    BIO *a = NULL, *b = NULL;
    pair(client, server, &a, &b);
#ifdef BHASH_OPENSSL_SSL_H
    assert(SSL_set_mtu(client, 512) && SSL_set_mtu(server, 512));
    drop_hello(client, b);
#endif
    connect_pair(client, server);
    check_handshake(client, 1, 0);
    check_handshake(server, 0, 0);
    char buf[32];
    assert(SSL_write(server, "hello", 5) == 5 && SSL_read(client, buf, sizeof(buf)) == 5);
    assert(!memcmp(buf, "hello", 5));
#ifdef BHASH_OPENSSL_SSL_H
    packet_tests(client, server, a, b);
#endif
    assert(SSL_shutdown(client) == 0);
    int result = SSL_read(server, buf, sizeof(buf));
    assert(result == 0 && SSL_get_error(server, result) == SSL_ERROR_ZERO_RETURN);
    assert(SSL_shutdown(server) == 1 && SSL_shutdown(client) == 1);
    assert(SSL_get_shutdown(client) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
    SSL_free(client);
    SSL_free(server);
#ifdef BHASH_OPENSSL_SSL_H
    puts("DTLS 1.2 English BIO pair, timeout, fragmentation, replay, blocked write and shutdown passed");
#else
    puts("DTLS 1.2 OpenSSL BIO pair and shutdown passed");
#endif
}

static void network_test(int port, int rsa) {
#ifdef _WIN32
    WSADATA ws;
    assert(!WSAStartup(MAKEWORD(2, 2), &ws));
#endif
    udp_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd != INVALID_SOCKET && (uintptr_t)fd <= INT_MAX);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (port) {
        assert(!connect(fd, (struct sockaddr *)&addr, sizeof(addr)));
    } else {
        assert(!bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
        socklen_t length = sizeof(addr);
        assert(!getsockname(fd, (struct sockaddr *)&addr, &length));
        printf("%d\n", (int)ntohs(addr.sin_port));
        fflush(stdout);
    }
    SSL *ssl = endpoint(!port, rsa, rsa ? "other.example.test" : "server.example.test");
    assert(SSL_set_fd(ssl, (int)fd) && SSL_get_fd(ssl) == (int)fd);
    assert(BIO_set_nbio(SSL_get_rbio(ssl), 1));
    time_t deadline = time(NULL) + 15;
    int sent = 0, received = 0;
    while (time(NULL) < deadline) {
        int result = port ? SSL_connect(ssl) : SSL_accept(ssl);
        assert(result == 1 || wants_io(ssl, result));
        if (result == 1) {
            check_handshake(ssl, port != 0, rsa);
            if (!sent) {
                assert(SSL_write(ssl, "bhash-dtls\n", 11) == 11);
                sent = 1;
            }
            char buf[1200];
            result = SSL_read(ssl, buf, sizeof(buf));
            if (result > 0) {
                assert(result >= 12 && !memcmp(buf, "openssl-dtls", 12));
                received = 1;
                assert(SSL_shutdown(ssl) >= 0);
                break;
            }
            assert(wants_io(ssl, result));
        }
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(fd, &readers);
        struct timeval interval = {0, 100000};
        assert(select((int)fd + 1, &readers, NULL, NULL, &interval) >= 0);
        assert(SSL_handle_events(ssl));
    }
    assert(sent && received);
    SSL_free(ssl);
    assert(!closesocket(fd));
#ifdef _WIN32
    WSACleanup();
#endif
    printf("DTLS 1.2 English %s with OpenSSL %s passed\n", port ? "client" : "server", rsa ? "RSA" : "P-256");
}

int main(int argc, char **argv) {
    if (argc == 1) memory_test();
    else {
        assert(argc == 3 && (!strcmp(argv[2], "rsa") || !strcmp(argv[2], "ec")));
        network_test(atoi(argv[1]), !strcmp(argv[2], "rsa"));
    }
    return 0;
}
