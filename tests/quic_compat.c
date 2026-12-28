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
#include <time.h>
#include <unistd.h>
typedef int udp_socket;
#define INVALID_SOCKET (-1)
#define closesocket close
#endif
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static BIO_ADDR *loopback(unsigned short port) {
    const unsigned char ip[] = {127, 0, 0, 1};
    BIO_ADDR *addr = BIO_ADDR_new();
    assert(addr && BIO_ADDR_rawmake(addr, AF_INET, ip, sizeof(ip), htons(port)));
    return addr;
}

static void addresses(void) {
    BIO_ADDR *addr = loopback(443);
    assert(BIO_ADDR_family(addr) == AF_INET && BIO_ADDR_rawport(addr) == htons(443));
    BIO_ADDR *copy = BIO_ADDR_dup(addr);
    assert(copy);
    BIO_ADDR_clear(addr);
    assert(BIO_ADDR_family(addr) == AF_UNSPEC && BIO_ADDR_copy(addr, copy));
    BIO_ADDR_free(copy);
    assert(BIO_ADDR_rawport(addr) == htons(443));
    unsigned char ip[16] = {0}, out[16];
    ip[15] = 1;
    assert(BIO_ADDR_rawmake(addr, AF_INET6, ip, sizeof(ip), htons(1234)));
    size_t len = 0;
    assert(BIO_ADDR_rawaddress(addr, NULL, &len) && len == sizeof(ip));
    assert(BIO_ADDR_rawaddress(addr, out, &len) && !memcmp(ip, out, len));
    assert(BIO_ADDR_family(addr) == AF_INET6 && BIO_ADDR_rawport(addr) == htons(1234));
    BIO_ADDR_free(addr);
}

static void packet_boundaries(void) {
    BIO *a, *b;
    assert(BIO_new_bio_dgram_pair(&a, 0, &b, 0));
    assert(BIO_write(a, "first", 5) == 5 && BIO_write(a, "second", 6) == 6);
    char buf[16];
    assert(BIO_ctrl_pending(b) == 5 && BIO_read(b, buf, 3) == 3 && !memcmp(buf, "fir", 3));
    assert(BIO_read(b, buf, sizeof(buf)) == 6 && !memcmp(buf, "second", 6));
    assert(BIO_read(b, buf, sizeof(buf)) < 0 && BIO_test_flags(b, BIO_FLAGS_READ));
    BIO_free(a);
#ifndef BHASH_REFERENCE
    assert(BIO_eof(b));
#endif
    BIO_free(b);
}

static void idle_tls(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = SSL_new(ctx);
    struct timeval tv;
    int infinite = 0;
    assert(ssl && SSL_get_event_timeout(ssl, &tv, &infinite) && infinite);
    assert(SSL_handle_events(ssl));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

#ifndef BHASH_REFERENCE
static udp_socket udp(void) {
    udp_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd != INVALID_SOCKET);
    return fd;
}

static void sockets(void) {
    udp_socket fd = udp(), sender = udp();
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(!bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
    socklen_t len = sizeof(addr);
    assert(!getsockname(fd, (struct sockaddr *)&addr, &len));
    BIO_ADDR *target = loopback(ntohs(addr.sin_port)), *source = BIO_ADDR_new();
    BIO *rx = BIO_new(BIO_s_datagram()), *tx = BIO_new_dgram((int)sender, BIO_NOCLOSE);
    assert(rx && tx && BIO_set_fd(rx, (int)fd, BIO_CLOSE) && BIO_set_nbio(rx, 1));
    char buf[16];
    assert(BIO_read(rx, buf, sizeof(buf)) < 0 && BIO_should_read(rx));
    assert(BIO_dgram_set_peer(tx, target) && BIO_write(tx, "test", 4) == 4);
    assert(BIO_read(rx, buf, sizeof(buf)) == 4 && !memcmp(buf, "test", 4));
    assert(BIO_dgram_get_peer(rx, source) && BIO_ADDR_rawport(source));
    assert(BIO_write(rx, "ok", 2) == 2);
    assert(BIO_read(tx, buf, sizeof(buf)) == 2 && !memcmp(buf, "ok", 2));
    BIO_MSG send[] = {{.data = "one", .data_len = 3, .peer = target},
                      {.data = "two", .data_len = 3, .peer = target}};
    size_t count;
    assert(BIO_sendmmsg(tx, send, sizeof(*send), 2, 0, &count) && count == 2);
    BIO_MSG recv[] = {{.data = buf, .data_len = 8, .peer = source},
                      {.data = buf + 8, .data_len = 8}, {.data = buf, .data_len = 8}};
    assert(BIO_recvmmsg(rx, recv, sizeof(*recv), 3, 0, &count) && count == 2);
    assert(recv[0].data_len == 3 && recv[1].data_len == 3);
    assert(!memcmp(buf, "one", 3) && !memcmp(buf + 8, "two", 3));
    BIO_ADDR_free(source);
    BIO_ADDR_free(target);
    BIO_free(rx);
    BIO_free(tx);
    assert(getsockname(fd, (struct sockaddr *)&addr, &len) < 0);
    assert(!getsockname(sender, (struct sockaddr *)&addr, &len));
    closesocket(sender);
}

static SSL *client(const char *host, const char *group) {
    static const unsigned char alpn[] = "\x0a" "bhash-test";
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    assert(ctx && SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(SSL_CTX_set1_groups_list(ctx, group));
    assert(!SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1));
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    assert(ssl && SSL_is_quic(ssl) && SSL_set_blocking_mode(ssl, 0));
    assert(SSL_set1_host(ssl, host) && SSL_set_tlsext_host_name(ssl, host));
    return ssl;
}

static void blocked_flight(void) {
    BIO *a, *b;
    assert(BIO_new_bio_dgram_pair(&a, 2048, &b, 2048));
    unsigned char packet[1200] = {0};
    assert(BIO_write(a, packet, sizeof(packet)) == sizeof(packet));
    SSL *ssl = client("server.example.test", "X25519");
    SSL_set_bio(ssl, a, a);
    int r = SSL_connect(ssl);
    assert(r < 0 && SSL_get_error(ssl, r) == SSL_ERROR_WANT_WRITE);
    assert(SSL_net_write_desired(ssl) && SSL_handle_events(ssl));
    struct timeval tv;
    int infinite;
    assert(SSL_get_event_timeout(ssl, &tv, &infinite) && !infinite && !tv.tv_sec && !tv.tv_usec);
    assert(BIO_read(b, packet, sizeof(packet)) == sizeof(packet) && !packet[0]);
    assert(SSL_handle_events(ssl) && !SSL_net_write_desired(ssl));
    assert(BIO_dgram_set_no_trunc(b, 1) && BIO_read(b, packet, 1) < 0);
    assert(BIO_ctrl_pending(b) == sizeof(packet));
    assert(BIO_read(b, packet, sizeof(packet)) == sizeof(packet) && (packet[0] & 0xc0) == 0xc0);
    assert(SSL_handle_events(ssl) && !BIO_ctrl_pending(b));
    assert(SSL_get_event_timeout(ssl, &tv, &infinite) && !infinite && (tv.tv_sec || tv.tv_usec));
    assert(!SSL_get_event_timeout(ssl, NULL, &infinite) && !SSL_get_event_timeout(ssl, &tv, NULL));
    SSL_free(ssl);
    assert(BIO_eof(b));
    BIO_free(b);
    puts("English QUIC blocked datagram and retry passed");
}

static void exchange(unsigned short port, const char *profile, const char *group, int lost) {
    const char *host = !strcmp(profile, "rsa") ? "other.example.test" : "server.example.test";
    SSL *ssl = client(host, group);
    udp_socket fd = udp();
    BIO_ADDR *peer = loopback(port);
    if (lost) {
        assert(SSL_set_fd(ssl, (int)fd) && SSL_set1_initial_peer_addr(ssl, peer));
    } else {
        BIO *bio = BIO_new_dgram((int)fd, BIO_NOCLOSE);
        assert(bio && BIO_dgram_set_peer(bio, peer));
        SSL_set_bio(ssl, bio, bio);
    }
    BIO_ADDR_free(peer);
    int r = SSL_connect(ssl);
    int error = SSL_get_error(ssl, r);
    if (r != 1 && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        fprintf(stderr, "English QUIC %s %s connect failed with SSL error %d\n", profile, group, error);
        abort();
    }
    if (lost) assert(error == SSL_ERROR_WANT_READ);
    assert(!SSL_set1_initial_peer_addr(ssl, NULL));
    int sent = 0, expired = 0;
    char reply[13];
    size_t used = 0;
    for (unsigned int turn = 0; turn < 100 && used < sizeof(reply); turn++) {
        if (!turn && r == 1) assert(SSL_is_init_finished(ssl));
        if (turn || r != 1) {
            struct timeval tv;
            int infinite;
            assert(SSL_get_event_timeout(ssl, &tv, &infinite));
            if (!turn && lost) assert(!infinite && (tv.tv_sec || tv.tv_usec));
            if (infinite || tv.tv_sec > 2) tv = (struct timeval){2, 0};
            fd_set read_set, write_set;
            FD_ZERO(&read_set);
            FD_ZERO(&write_set);
            if (SSL_net_read_desired(ssl)) FD_SET(fd, &read_set);
            if (SSL_net_write_desired(ssl)) FD_SET(fd, &write_set);
            int ready = select((int)fd + 1, &read_set, &write_set, NULL, &tv);
            assert(ready >= 0);
            if (!ready && !infinite && !sent) expired++;
            assert(SSL_handle_events(ssl));
        }
        if (!SSL_is_init_finished(ssl)) continue;
        if (!sent) {
            const char *negotiated = SSL_get0_group_name(ssl);
            assert(SSL_get_verify_result(ssl) == X509_V_OK && negotiated && !strcmp(negotiated, group));
            const unsigned char *selected;
            unsigned int len;
            SSL_get0_alpn_selected(ssl, &selected, &len);
            assert(len == 10 && !memcmp(selected, "bhash-test", len));
            assert(SSL_write(ssl, "bhash-quic\n", 11) == 11);
            sent = 1;
        }
        r = SSL_read(ssl, reply + used, (int)(sizeof(reply) - used));
        if (r > 0) used += (size_t)r;
        else assert(SSL_get_error(ssl, r) == SSL_ERROR_WANT_READ);
    }
    assert(used == sizeof(reply) && !memcmp(reply, "openssl-quic\n", sizeof(reply)));
    assert(!lost || expired);
    assert(SSL_shutdown(ssl) == 1);
    SSL_free(ssl);
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    assert(!getsockname(fd, (struct sockaddr *)&addr, &len));
    closesocket(fd);
    printf("English QUIC %s %s with OpenSSL passed%s\n", profile, group, lost ? " after first flight loss" : "");
}
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA ws;
    assert(!WSAStartup(MAKEWORD(2, 2), &ws));
#endif
    if (argc == 1) {
        addresses();
        packet_boundaries();
        idle_tls();
#ifdef BHASH_REFERENCE
        puts("OpenSSL BIO_ADDR, datagram boundaries and TLS idle timeout passed");
#else
        sockets();
        blocked_flight();
        puts("English BIO_ADDR, datagram boundaries and TLS idle timeout passed");
#endif
    } else {
#ifdef BHASH_REFERENCE
        (void)argv;
        return 1;
#else
        assert(argc == 4);
        exchange((unsigned short)atoi(argv[1]), argv[2], argv[3], !strcmp(argv[3], "X25519"));
#endif
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
