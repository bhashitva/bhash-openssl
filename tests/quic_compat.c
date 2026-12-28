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
#ifndef BHASH_REFERENCE
#include <bhashopenssl.h>
#endif
#if defined(BHASH_REFERENCE) && !defined(_WIN32)
#include <openssl/err.h>
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) && defined(BHASH_REFERENCE)
extern long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
extern long SSL_ctrl(SSL *, int, long, void *);
#define SSL_CTX_set1_groups_list(ctx, names) SSL_CTX_ctrl(ctx, 92, 0, (void *)(names))
#define SSL_set_tlsext_host_name(ssl, name) SSL_ctrl(ssl, 55, 0, (void *)(name))
#endif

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

static udp_socket udp(void) {
    udp_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd != INVALID_SOCKET);
    return fd;
}

static void round_trip(SSL *ssl, const char *text, int server) {
    char data[32];
    size_t length = strlen(text);
    assert(length <= sizeof(data));
    if (!server) assert(SSL_write(ssl, text, (int)length) == (int)length);
    size_t used = 0;
    while (used < length) {
        int n = SSL_read(ssl, data + used, (int)(length - used));
        if (n <= 0) {
            fprintf(stderr, "QUIC %s read failed with error %d\n", server ? "server" : "client", SSL_get_error(ssl, n));
            abort();
        }
        used += (size_t)n;
    }
    assert(!memcmp(text, data, length));
    if (server) assert(SSL_write(ssl, data, (int)length) == (int)length);
}

static SSL *open_stream(SSL *conn, int incoming, uint64_t id) {
    SSL *stream = incoming ? SSL_accept_stream(conn, 0) : SSL_new_stream(conn, 0);
    assert(stream && SSL_get_stream_id(stream) == id && SSL_get_stream_type(stream) == SSL_STREAM_TYPE_BIDI);
    assert(SSL_get0_connection(stream) == conn && SSL_is_stream_local(stream) == !incoming);
    return stream;
}

static void read_exact(SSL *stream, unsigned char *data, size_t size) {
    size_t offset = 0;
    while (offset < size) {
        int n = SSL_read(stream, data + offset, (int)(size - offset));
        if (n <= 0) {
            fprintf(stderr, "QUIC stream %llu read failed with error %d\n",
                    (unsigned long long)SSL_get_stream_id(stream), SSL_get_error(stream, n));
            abort();
        }
        offset += (size_t)n;
    }
}

static void finish_stream(SSL *stream, int incoming) {
    char end;
    if (!incoming) assert(SSL_stream_conclude(stream, 0));
    assert(SSL_read(stream, &end, 1) == 0 && SSL_get_error(stream, 0) == SSL_ERROR_ZERO_RETURN);
    if (incoming) assert(SSL_stream_conclude(stream, 0));
    SSL_free(stream);
}

static SSL *one_way(SSL *conn, int incoming, uint64_t id) {
    SSL *stream = incoming ? SSL_accept_stream(conn, 0) : SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
    assert(stream && SSL_get0_connection(stream) == conn && SSL_get_stream_id(stream) == id);
    assert(SSL_is_stream_local(stream) == !incoming);
    int expected_type = incoming ? SSL_STREAM_TYPE_READ : SSL_STREAM_TYPE_WRITE;
    assert(SSL_get_stream_type(stream) == expected_type);
    assert(SSL_get_stream_read_state(stream) == (incoming ? SSL_STREAM_STATE_OK : SSL_STREAM_STATE_WRONG_DIR));
    assert(SSL_get_stream_write_state(stream) == (incoming ? SSL_STREAM_STATE_WRONG_DIR : SSL_STREAM_STATE_OK));
#ifndef BHASH_REFERENCE
    char byte;
    int n = incoming ? SSL_write(stream, "x", 1) : SSL_read(stream, &byte, 1);
    assert(n < 0 && SSL_get_error(stream, n) == SSL_ERROR_SSL);
    if (incoming) {
        assert(!SSL_stream_conclude(stream, 0) && !SSL_stream_reset(stream, NULL, 0));
    }
#endif
    return stream;
}

static void unidirectional(SSL *conn, SSL *sync, int server) {
    uint64_t local = server ? 3 : 2, remote = server ? 2 : 3;
    SSL *slow = one_way(conn, 0, local);
    assert(SSL_write(slow, "held", 4) == 4);
    SSL *busy = one_way(conn, 0, local + 4);
    assert(SSL_write(busy, "start", 5) == 5);
    SSL *peer_slow = one_way(conn, 1, remote);
    SSL *peer_busy = one_way(conn, 1, remote + 4);
    unsigned char sent[4096], received[4096];
    read_exact(peer_busy, received, 5);
    assert(!memcmp(received, "start", 5));
    // Both endpoints send while their first incoming stream stays unread.
    for (int block = 0; block < 12; block++) {
        fprintf(stderr, "Unidirectional transfer block %d\n", block + 1);
        for (size_t i = 0; i < sizeof(sent); i++) sent[i] = (unsigned char)(i + block + local);
        assert(SSL_write(busy, sent, sizeof(sent)) == sizeof(sent));
        read_exact(peer_busy, received, sizeof(received));
        for (size_t i = 0; i < sizeof(received); i++)
            assert(received[i] == (unsigned char)(i + block + remote));
    }
    fprintf(stderr, "Finishing unidirectional transfers\n");
    assert(SSL_stream_conclude(busy, 0));
    char end;
    assert(SSL_read(peer_busy, &end, 1) == 0 && SSL_get_error(peer_busy, 0) == SSL_ERROR_ZERO_RETURN);
    assert(SSL_get_stream_read_state(peer_busy) == SSL_STREAM_STATE_FINISHED);
    assert(SSL_handle_events(conn));
#ifndef BHASH_REFERENCE
    assert(SSL_get_stream_write_state(busy) == SSL_STREAM_STATE_FINISHED);
#endif
    SSL_free(peer_busy);
    SSL_free(busy);
    read_exact(peer_slow, received, 4);
    assert(!memcmp(received, "held", 4));
    // RESET_STREAM may discard unread data. Confirm both reads before resetting.
    fprintf(stderr, "Synchronizing unidirectional readers\n");
    round_trip(sync, "held-read", server);
    SSL_STREAM_RESET_ARGS args = {.quic_error_code = 0x500 + local};
    assert(SSL_stream_reset(slow, &args, sizeof(args)));
    assert(SSL_get_stream_write_state(slow) == SSL_STREAM_STATE_RESET_LOCAL);
    fprintf(stderr, "Waiting for peer reset\n");
    assert(SSL_read(peer_slow, &end, 1) <= 0);
    uint64_t code;
    assert(SSL_get_stream_read_state(peer_slow) == SSL_STREAM_STATE_RESET_REMOTE);
    assert(SSL_get_stream_read_error_code(peer_slow, &code) == 1 && code == 0x500 + remote);
    SSL_free(peer_slow);
    SSL_free(slow);
    puts("QUIC concurrent unidirectional streams, 48 KiB per endpoint, FIN and reset passed");
}

static void multiplex(SSL *conn, int server) {
    assert(SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE));
    assert(SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0));
    assert(SSL_get_stream_id(conn) == UINT64_MAX && SSL_get_stream_type(conn) == SSL_STREAM_TYPE_NONE);
#ifndef BHASH_REFERENCE
    assert(SSL_write(conn, "x", 1) < 0 && SSL_get_error(conn, -1) == SSL_ERROR_SSL);
    assert(SSL_read(conn, (char[1]){0}, 1) < 0 && SSL_get_error(conn, -1) == SSL_ERROR_SSL);
#endif
    SSL *slow = open_stream(conn, server, 0);
    if (!server) assert(SSL_write(slow, "slow", 4) == 4);
    SSL *busy = open_stream(conn, server, 4);
    if (!server) assert(SSL_write(busy, "busy", 4) == 4);
    SSL *reverse = open_stream(conn, !server, 1);
    round_trip(reverse, "server", !server);
    unsigned char data[4096], reply[4096];
    if (server) {
        read_exact(busy, reply, 4);
        assert(!memcmp(reply, "busy", 4));
        assert(SSL_write(busy, "go", 2) == 2);
    } else {
        read_exact(busy, reply, 2);
        assert(!memcmp(reply, "go", 2));
    }
    // Keep stream 0 unread while stream 4 traverses three receive windows.
    for (int block = 0; block < 24; block++) {
        fprintf(stderr, "Bidirectional transfer block %d\n", block + 1);
        for (size_t i = 0; i < sizeof(data); i++) data[i] = (unsigned char)(block + i);
        if (!server) assert(SSL_write(busy, data, sizeof(data)) == sizeof(data));
        read_exact(busy, reply, sizeof(reply));
        assert(!memcmp(data, reply, sizeof(data)));
        if (server) assert(SSL_write(busy, reply, sizeof(reply)) == sizeof(reply));
    }
    fprintf(stderr, "Finishing bidirectional transfer\n");

    finish_stream(busy, server);
    if (server) {
        assert(SSL_pending(slow) == 4);
        read_exact(slow, reply, 4);
        assert(!memcmp(reply, "slow", 4));
        assert(SSL_write(slow, "resume", 6) == 6);
    } else {
        read_exact(slow, reply, 6);
        assert(!memcmp(reply, "resume", 6));
    }
    // A reset terminates only the initiating side's send direction.
    if (server) {
        SSL_STREAM_RESET_ARGS args = {.quic_error_code = 0x12345};
        assert(SSL_stream_reset(reverse, &args, sizeof(args)));
        assert(SSL_get_stream_write_state(reverse) == SSL_STREAM_STATE_RESET_LOCAL);
        assert(SSL_write(slow, "reset", 5) == 5);
        read_exact(reverse, reply, 4);
        assert(!memcmp(reply, "back", 4));
    } else {
        read_exact(slow, reply, 5);
        assert(!memcmp(reply, "reset", 5));
        assert(SSL_handle_events(conn));
        uint64_t code = 0;
        assert(SSL_get_stream_read_state(reverse) == SSL_STREAM_STATE_RESET_REMOTE);
        assert(SSL_get_stream_read_error_code(reverse, &code) == 1 && code == 0x12345);
        assert(SSL_write(reverse, "back", 4) == 4);
        assert(SSL_stream_conclude(reverse, 0));
    }
    SSL_free(reverse);
    fprintf(stderr, "Starting unidirectional transfers\n");

    unidirectional(conn, slow, server);
    round_trip(slow, "alive", server);
    fprintf(stderr, "Closing first connection stream\n");
    finish_stream(slow, server);
    puts("QUIC concurrent bidirectional streams, 96 KiB transfer and independent reset passed");
}

static SSL *pair_client(udp_socket fd, const char *host, const char *group, unsigned short port, const char *suite) {
    static const unsigned char alpn[] = "\x0a" "bhash-test";
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    assert(ctx && SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(SSL_CTX_set1_groups_list(ctx, group));
    assert(SSL_CTX_set_ciphersuites(ctx, suite));
    assert(!SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1));
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    assert(ssl && SSL_set_fd(ssl, (int)fd) && SSL_set_blocking_mode(ssl, 1));
    BIO_ADDR *target = loopback(port);
    assert(SSL_set1_initial_peer_addr(ssl, target));
    BIO_ADDR_free(target);
    assert(SSL_set1_host(ssl, host) && SSL_set_tlsext_host_name(ssl, host));
    int r = SSL_connect(ssl);
    if (r != 1) {
        fprintf(stderr, "QUIC %s connect failed with error %d\n", group, SSL_get_error(ssl, r));
#if defined(BHASH_REFERENCE) && !defined(_WIN32)
        ERR_print_errors_fp(stderr);
#endif
        abort();
    }
    assert(SSL_get_verify_result(ssl) == X509_V_OK);
    const unsigned char *selected;
    unsigned int size;
    SSL_get0_alpn_selected(ssl, &selected, &size);
    assert(size == 10 && !memcmp(selected, "bhash-test", size));
    return ssl;
}

static void check_negotiation(SSL *conn, const char *group, const char *suite) {
    const char *name = SSL_get0_group_name(conn);
    // OpenSSL reports the TLS group name x25519 and accepts X25519 as an alias.
    if (!name || (strcmp(name, group) && (strcmp(group, "X25519") || strcmp(name, "x25519")))) {
        fprintf(stderr, "QUIC expected %s, negotiated %s\n", group, name ? name : "none");
        abort();
    }
    assert(!strcmp(SSL_get_cipher_name(conn), suite));
}

static void update_keys(SSL *conn, SSL *stream, int server) {
    assert(!SSL_key_update(stream, SSL_KEY_UPDATE_REQUESTED));
    if (!SSL_key_update(conn, server ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED)) {
        fprintf(stderr, "QUIC %s key update failed\n", server ? "server" : "client");
        abort();
    }
    assert(SSL_get_key_update_type(conn) == SSL_KEY_UPDATE_NONE);
}

static void pair_clients(unsigned short port, const char *profile, const char *group, const char *suite, const char *expected) {
    const char *host = !strcmp(profile, "rsa") ? "other.example.test" : "server.example.test";
    udp_socket first = udp(), second = udp();
    fprintf(stderr, "Connecting first client\n");
    SSL *a = pair_client(first, host, group, port, suite);
    fprintf(stderr, "Connecting second client\n");
    SSL *b = pair_client(second, host, group, port, suite);
    assert(SSL_handle_events(b));
    if (expected) {
        check_negotiation(a, expected, suite);
        check_negotiation(b, expected, suite);
        SSL *s = open_stream(a, 0, 0);
        round_trip(s, "first", 0);
        update_keys(a, s, 0);
        round_trip(s, "client updated", 0);
        finish_stream(s, 0);
    } else multiplex(a, 0);
    fprintf(stderr, "Testing second connection\n");
    round_trip(b, "second", 0);
    char end;
    // Keep the UDP socket alive until the listener has sent its close.
    fprintf(stderr, "Testing second connection after closing first\n");
    round_trip(b, "still connected", 0);
    SSL_free(a);
    closesocket(first);
    assert(SSL_stream_conclude(b, 0));
    assert(SSL_read(b, &end, 1) == 0);
    // FIN closes the stream. Keep the UDP socket open until the peer
    // closes the connection, even if those frames arrive separately.
    for (int turn = 0; turn < 20 && !(SSL_get_shutdown(b) & SSL_RECEIVED_SHUTDOWN); turn++) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(second, &readable);
        struct timeval timeout = {0, 50000};
        assert(select((int)second + 1, &readable, NULL, NULL, &timeout) >= 0);
        assert(SSL_handle_events(b));
    }
    assert(SSL_get_shutdown(b) & SSL_RECEIVED_SHUTDOWN);
    SSL_free(b);
    closesocket(second);
    if (expected) printf("QUIC key updates and negotiation passed for %s %s\n", expected, suite);
    puts("QUIC clients verified the hostname, ALPN and independent streams");
}

static int protocol(SSL *ssl, const unsigned char **out, unsigned char *length,
                    const unsigned char *in, unsigned int size, void *arg) {
    (void)ssl;
    int *calls = arg;
    (*calls)++;
    if (size != 11 || in[0] != 10 || memcmp(in + 1, "bhash-test", 10))
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = in + 1;
    *length = 10;
    return SSL_TLSEXT_ERR_OK;
}

static SSL *accept_peer(SSL *listener, const char *group) {
    SSL *conn = SSL_accept_connection(listener, 0);
    assert(conn && SSL_is_connection(conn) && SSL_get0_listener(conn) == listener);
    assert(SSL_accept(conn) == 1 && SSL_is_init_finished(conn));
    assert(SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE));
    const char *selected = SSL_get0_group_name(conn);
#ifndef BHASH_REFERENCE
    assert(selected && !strcmp(selected, group));
#else
    (void)selected;
    (void)group;
#endif
    const unsigned char *name;
    unsigned int size;
    SSL_get0_alpn_selected(conn, &name, &size);
    assert(size == 10 && !memcmp(name, "bhash-test", size));
    return conn;
}

static SSL *accept_stream(SSL *conn) {
    SSL *stream = SSL_accept_stream(conn, 0);
    assert(stream && SSL_get0_connection(stream) == conn && SSL_get_stream_id(stream) == 0);
    assert(!SSL_get_accept_stream_queue_len(conn) && !SSL_accept_stream(conn, SSL_ACCEPT_STREAM_NO_BLOCK));
    return stream;
}

static void finish_peer(SSL *conn, SSL *stream) {
    char end;
    assert(SSL_read(stream, &end, 1) == 0 && SSL_get_error(stream, 0) == SSL_ERROR_ZERO_RETURN);
    assert(SSL_stream_conclude(stream, 0));
    SSL_free(stream);
    assert(SSL_shutdown(conn) >= 0);
    SSL_free(conn);
}

static void serve(const char *profile, const char *group, const char *suite, const char *expected) {
    int rsa = !strcmp(profile, "rsa"), calls = 0;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    assert(ctx && SSL_CTX_set1_groups_list(ctx, group));
    if (suite) assert(SSL_CTX_set_ciphersuites(ctx, suite));
    assert(SSL_CTX_use_certificate_chain_file(ctx, rsa ? "compat-site.pem" : "compat-chain.pem"));
    assert(SSL_CTX_use_PrivateKey_file(ctx, rsa ? "compat-site.key" : "compat-key.pem", SSL_FILETYPE_PEM));
    SSL_CTX_set_alpn_select_cb(ctx, protocol, &calls);
#ifndef BHASH_REFERENCE
    assert(!SSL_new_listener(ctx, 1));
#endif
    SSL *listener = SSL_new_listener(ctx, 0);
    SSL_CTX_free(ctx);
    assert(listener && SSL_is_listener(listener) && SSL_get0_listener(listener) == listener);
    udp_socket fd = udp();
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(!bind(fd, (struct sockaddr *)&address, sizeof(address)));
    socklen_t length = sizeof(address);
    assert(!getsockname(fd, (struct sockaddr *)&address, &length));
    assert(SSL_set_fd(listener, (int)fd) && SSL_listen(listener) && SSL_listen(listener));
    assert(!SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK));
    assert(!SSL_get_accept_connection_queue_len(listener));
    printf("%d\n", (int)ntohs(address.sin_port));
    fflush(stdout);
    fprintf(stderr, "Accepting first client\n");
    SSL *a = accept_peer(listener, expected ? expected : group);
    fprintf(stderr, "Accepting second client\n");
    SSL *b = accept_peer(listener, expected ? expected : group);
    // OpenSSL invokes the callback for both ClientHellos during a retry.
    // The Bhash listener selects once after group negotiation.
    int valid_calls = calls == 2;
#ifdef BHASH_REFERENCE
    if (expected && calls == 4) valid_calls = 1;
#endif
    if (!valid_calls) {
        fprintf(stderr, "QUIC ALPN selection ran %d times for two connections\n", calls);
        abort();
    }
    assert(a != b && !SSL_get_accept_connection_queue_len(listener));
    if (expected) {
        check_negotiation(a, expected, suite);
        check_negotiation(b, expected, suite);
        SSL *s = accept_stream(a);
        round_trip(s, "first", 1);
        round_trip(s, "client updated", 1);
        finish_stream(s, 1);
    } else multiplex(a, 1);
    fprintf(stderr, "Waiting for second connection stream\n");
    SSL *sb = accept_stream(b);
    round_trip(sb, "second", 1);
    if (expected) {
        // The client's first stream can reach the server before its delayed
        // ACK of HANDSHAKE_DONE and the session ticket. Service the listener
        // until the outstanding packets have been acknowledged.
        for (int turn = 0; turn < 20; turn++) {
            struct timeval timeout;
            int infinite;
            assert(SSL_handle_events(listener));
            assert(SSL_get_event_timeout(listener, &timeout, &infinite));
            if (infinite) break;
            if (timeout.tv_sec || timeout.tv_usec > 50000) timeout = (struct timeval){0, 50000};
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(fd, &readable);
            assert(select((int)fd + 1, &readable, NULL, NULL, &timeout) >= 0);
        }
        update_keys(b, sb, 1);
    }
    assert(SSL_shutdown(a) >= 0);
    SSL_free(a);
    round_trip(sb, "still connected", 1);
    fprintf(stderr, "Closing second connection\n");
    finish_peer(b, sb);
    SSL_free(listener);
    assert(!getsockname(fd, (struct sockaddr *)&address, &length));
    closesocket(fd);
    if (expected) printf("QUIC key updates and negotiation passed for %s %s\n", expected, suite);
    else printf("QUIC listener %s %s passed two concurrent connections and bidirectional streams\n", profile, group);
}

#ifndef BHASH_REFERENCE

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

static SSL *client(const char *host, const char *group, const char *suite) {
    static const unsigned char alpn[] = "\x0a" "bhash-test";
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    assert(ctx && SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(SSL_CTX_set1_groups_list(ctx, group));
    if (suite) assert(SSL_CTX_set_ciphersuites(ctx, suite));
    assert(!SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1));
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    assert(ssl && SSL_is_quic(ssl) && SSL_set_blocking_mode(ssl, 0));
    assert(SSL_set1_host(ssl, host) && SSL_set_tlsext_host_name(ssl, host));
    return ssl;
}

static void default_uni_test(SSL *client_ssl, SSL *server_ssl) {
    assert(SSL_set_default_stream_mode(client_ssl, SSL_DEFAULT_STREAM_MODE_AUTO_UNI));
    assert(SSL_set_default_stream_mode(server_ssl, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
    assert(SSL_write(client_ssl, "auto", 4) == 4);
    assert(SSL_get_stream_id(client_ssl) == 2 && SSL_get_stream_type(client_ssl) == SSL_STREAM_TYPE_WRITE);
    unsigned char data[4];
    read_exact(server_ssl, data, sizeof(data));
    assert(!memcmp(data, "auto", 4));
    assert(SSL_get_stream_id(server_ssl) == 2 && SSL_get_stream_type(server_ssl) == SSL_STREAM_TYPE_READ);
    puts("English QUIC automatic unidirectional default stream passed");

    // A blocking close must send the rest of a paced write and its FIN.
    unsigned char sent[8192], received[8192];
    memset(sent, 0xA5, sizeof(sent));
    assert(SSL_set_blocking_mode(client_ssl, 1));
    assert(SSL_write(client_ssl, sent, sizeof(sent)) == sizeof(sent));
    assert(SSL_stream_conclude(client_ssl, 0));
    assert(SSL_shutdown(client_ssl) == 1);
    assert(SSL_handle_events(server_ssl));
    read_exact(server_ssl, received, sizeof(received));
    assert(!memcmp(received, sent, sizeof(sent)));
    assert(SSL_read(server_ssl, data, sizeof(data)) == 0);
    assert(SSL_get_stream_read_state(server_ssl) == SSL_STREAM_STATE_FINISHED);
    puts("English QUIC blocking shutdown drained paced stream data and FIN");
}

enum stream_case { BIDIRECTIONAL, UNIDIRECTIONAL, DEFAULT_UNIDIRECTIONAL };

static SSL *loopback_handshake(SSL *listener, udp_socket fd, unsigned short port, SSL *c) {
    BIO_ADDR *target = loopback(port);
    assert(SSL_set_fd(c, (int)fd) && SSL_set1_initial_peer_addr(c, target));
    BIO_ADDR_free(target);
    assert(SSL_set_default_stream_mode(c, SSL_DEFAULT_STREAM_MODE_NONE));
    int r = SSL_connect(c);
    assert(r < 0 && SSL_get_error(c, r) == SSL_ERROR_WANT_READ);
    SSL *s = NULL;
    for (int turn = 0; turn < 100 && !s; turn++) {
        assert(SSL_handle_events(c));
        s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }
    if (!s || !SSL_is_init_finished(c)) {
        fprintf(stderr, "QUIC loopback client finished %d, accepted %d, listener error %d\n",
                SSL_is_init_finished(c), s != NULL, SSL_get_error(listener, 0));
        abort();
    }
    assert(SSL_handle_events(c) && SSL_handle_events(listener));
    return s;
}

static SSL *connect_loopback(SSL *listener, udp_socket fd, unsigned short port, SSL **client_ssl,
                             const char *groups, const char *suite) {
    *client_ssl = client("server.example.test", groups, suite);
    return loopback_handshake(listener, fd, port, *client_ssl);
}

static void shared_deadline(SSL *listener, SSL *sender, unsigned short port) {
    udp_socket fd = udp();
    SSL *peer;
    SSL *idle = connect_loopback(listener, fd, port, &peer, "X25519", NULL);
    struct timeval tv;
    int infinite;
    assert(SSL_get_event_timeout(idle, &tv, &infinite) && infinite);
    SSL *stream = SSL_new_stream(sender, SSL_STREAM_FLAG_UNI);
    assert(stream && SSL_write(stream, "timer", 5) == 5);
    // The idle connection shares the socket and needs the sender's deadline.
    assert(SSL_get_event_timeout(idle, &tv, &infinite) && !infinite);
    assert(SSL_get_event_timeout(listener, &tv, &infinite) && !infinite);
    assert(SSL_stream_conclude(stream, 0));
    SSL_free(stream);
    SSL_free(idle);
    SSL_free(peer);
    closesocket(fd);
    puts("QUIC shared listener deadline passed");
}

static SSL *loopback_listener(udp_socket fd, const char *group, const char *suite, unsigned short *port, int early) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    assert(ctx && SSL_CTX_use_certificate_chain_file(ctx, "compat-chain.pem"));
    assert(SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM));
    if (group) assert(SSL_CTX_set1_groups_list(ctx, group));
    if (suite) assert(SSL_CTX_set_ciphersuites(ctx, suite));
    static const unsigned char alpn[] = "\x0a" "bhash-test";
    assert(!SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1));
    if (early) assert(SSL_CTX_set_max_early_data(ctx, UINT32_MAX));
    SSL *listener = SSL_new_listener(ctx, 0);
    SSL_CTX_free(ctx);

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(!bind(fd, (struct sockaddr *)&address, sizeof(address)));
    socklen_t length = sizeof(address);
    assert(!getsockname(fd, (struct sockaddr *)&address, &length));
    assert(SSL_set_fd(listener, (int)fd) && SSL_set_blocking_mode(listener, 0) && SSL_listen(listener));
    *port = ntohs(address.sin_port);
    return listener;
}

static unsigned short socket_port(udp_socket fd) {
    struct sockaddr_in address;
    socklen_t length = sizeof(address);
    assert(!getsockname(fd, (struct sockaddr *)&address, &length));
    return address.sin_port;
}

// Keep OpenSSL's peer address fixed while changing the source port of
// forwarded datagrams. No key material or packet contents enter the relay.
static void rebind_relay(void) {
    udp_socket fd = udp(), relay = udp(), upstream[] = {udp(), udp()};
    unsigned short port;
    SSL *listener = loopback_listener(fd, "X25519", "TLS_AES_128_GCM_SHA256", &port, 0);
    struct sockaddr_in target = {0}, source = {0};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target.sin_port = htons(port);
    for (int i = 0; i < 2; ++i)
        assert(!connect(upstream[i], (struct sockaddr *)&target, sizeof(target)));
    struct sockaddr_in local = target;
    local.sin_port = 0;
    assert(!bind(relay, (struct sockaddr *)&local, sizeof(local)));
    printf("%u\n", (unsigned)ntohs(socket_port(relay)));
    fflush(stdout);

    SSL *conn = NULL;
    BIO_ADDR *peer = BIO_ADDR_new();
    assert(peer);
    int stage = 0, changed = 0;
    char data[16];
    for (int step = 0; step < 400 && stage < 3; ++step) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(relay, &readable);
        FD_SET(upstream[0], &readable);
        FD_SET(upstream[1], &readable);
        int highest = (int)relay;
        for (int i = 0; i < 2; ++i) if ((int)upstream[i] > highest) highest = (int)upstream[i];
        struct timeval timeout = {0, 25000};
        assert(select(highest + 1, &readable, NULL, NULL, &timeout) >= 0);
        char packet[2048];
        if (FD_ISSET(relay, &readable)) {
            socklen_t size = sizeof(source);
            int n = recvfrom(relay, packet, sizeof(packet), 0, (struct sockaddr *)&source, &size);
            assert(n > 0 && send(upstream[stage != 0], packet, n, 0) == n);
        }
        for (int i = 0; i < 2; ++i) {
            if (!FD_ISSET(upstream[i], &readable)) continue;
            int n = recv(upstream[i], packet, sizeof(packet), 0);
            assert(n > 0 && sendto(relay, packet, n, 0, (struct sockaddr *)&source, sizeof(source)) == n);
        }
        assert(SSL_handle_events(listener));
        if (!conn) {
            conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
            if (!conn) continue;
            assert(SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
        }
        assert(SSL_bhash_quic_get_peer_addr(conn, peer));
        if (BIO_ADDR_rawport(peer) == socket_port(upstream[1])) changed = 1;
        if (stage == 1 && !changed) continue;
        int n = SSL_read(conn, data, sizeof(data));
        if (n < 0) {
            assert(SSL_get_error(conn, n) == SSL_ERROR_WANT_READ);
            continue;
        }
        if (stage == 0) assert(n == 5 && !memcmp(data, "first", 5));
        if (stage == 1) assert(n == 6 && !memcmp(data, "second", 6));
        if (stage == 2) assert(n == 4 && !memcmp(data, "done", 4));
        if (stage < 2) assert(SSL_write(conn, data, n) == n);
        stage++;
    }
    assert(stage == 3 && changed && SSL_get_stream_id(conn) == 0);
    BIO_ADDR_free(peer);
    SSL_free(conn);
    SSL_free(listener);
    closesocket(upstream[0]);
    closesocket(upstream[1]);
    closesocket(relay);
    closesocket(fd);
    puts("OpenSSL QUIC client survived validated NAT rebinding on the Bhash server");
}

static void migration_test(void) {
    udp_socket fd = udp(), first = udp(), second = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, "X25519", "TLS_AES_128_GCM_SHA256", &port, 0);
    SSL *client_ssl, *server_ssl = connect_loopback(listener, first, port, &client_ssl, "X25519", NULL);
    SSL *out = SSL_new_stream(client_ssl, 0);
    assert(out && SSL_write(out, "before", 6) == 6 && SSL_handle_events(listener));
    SSL *in = SSL_accept_stream(server_ssl, SSL_ACCEPT_STREAM_NO_BLOCK);
    char data[8];
    assert(in && SSL_read(in, data, sizeof(data)) == 6 && !memcmp(data, "before", 6));
    assert(!SSL_bhash_quic_probe(server_ssl, (int)second, NULL));
    assert(SSL_bhash_quic_probe(client_ssl, (int)second, NULL));
    assert(!SSL_bhash_quic_migrate(client_ssl));
    for (int step = 0; step < 20; step++) {
        assert(SSL_handle_events(listener) && SSL_handle_events(client_ssl));
        if (SSL_bhash_quic_path_status(client_ssl) == BHASH_QUIC_PATH_VALIDATED) break;
    }
    assert(SSL_bhash_quic_path_status(client_ssl) == BHASH_QUIC_PATH_VALIDATED);
    BIO_ADDR *peer = BIO_ADDR_new();
    assert(peer && SSL_bhash_quic_get_peer_addr(server_ssl, peer));
    assert(BIO_ADDR_rawport(peer) == socket_port(first));
    assert(SSL_bhash_quic_migrate(client_ssl) && SSL_get_fd(out) == (int)second);
    assert(SSL_write(out, "after", 5) == 5);
    for (int step = 0; step < 20; step++) {
        assert(SSL_handle_events(listener) && SSL_handle_events(client_ssl));
        assert(SSL_bhash_quic_get_peer_addr(server_ssl, peer));
        if (BIO_ADDR_rawport(peer) == socket_port(second)) break;
    }
    assert(BIO_ADDR_rawport(peer) == socket_port(second));
    assert(SSL_read(in, data, sizeof(data)) == 5 && !memcmp(data, "after", 5));
    assert(SSL_write(in, "reply", 5) == 5 && SSL_handle_events(client_ssl));
    assert(SSL_read(out, data, sizeof(data)) == 5 && !memcmp(data, "reply", 5));
    assert(SSL_stream_conclude(out, 0) && SSL_handle_events(listener));
    assert(SSL_read(in, data, sizeof(data)) == 0);
    BIO_ADDR_free(peer);
    SSL_free(in);
    SSL_free(out);
    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_free(listener);
    closesocket(first);
    closesocket(second);
    closesocket(fd);
    puts("English QUIC path validation and migration preserved a bidirectional stream");
}

static void replay_test(void) {
    udp_socket fd = udp(), first = udp(), a = udp(), b = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, "X25519", "TLS_AES_128_GCM_SHA256", &port, 1);
    SSL *c = client("server.example.test", "X25519", "TLS_AES_128_GCM_SHA256");
    SSL_CTX *ctx = SSL_get_SSL_CTX(c);
    assert(SSL_CTX_up_ref(ctx));
    SSL *s = loopback_handshake(listener, first, port, c);
    SSL_SESSION *ticket = SSL_get1_session(c);
    assert(ticket && SSL_SESSION_get_max_early_data(ticket) == UINT32_MAX);
    SSL_free(c);
    SSL_free(s);
    closesocket(first);

    BIO *input, *capture;
    assert(BIO_new_bio_dgram_pair(&input, 4096, &capture, 4096));
    c = SSL_new(ctx);
    assert(c && SSL_set_blocking_mode(c, 0) && SSL_set1_host(c, "server.example.test"));
    assert(SSL_set_tlsext_host_name(c, "server.example.test") && SSL_set_session(c, ticket));
    SSL_set_bio(c, input, input);
    size_t size;
    assert(SSL_write_early_data(c, "once", 4, &size) && size == 4);
    char initial[1200], early[1200];
    assert(BIO_read(capture, initial, sizeof(initial)) == sizeof(initial));
    int length = BIO_read(capture, early, sizeof(early));
    assert(length > 0 && (early[0] & 0xf0) == 0xd0);
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    // Replay the exact same ClientHello and protected payload from a different
    // UDP port, forcing the listener to create a new connection.
    for (int attempt = 0; attempt < 2; attempt++) {
        udp_socket peer = attempt ? b : a;
        assert(sendto(peer, initial, sizeof(initial), 0, (struct sockaddr *)&address, sizeof(address)) ==
               sizeof(initial));
        assert(sendto(peer, early, length, 0, (struct sockaddr *)&address, sizeof(address)) == length);
        assert(sendto(peer, early, length, 0, (struct sockaddr *)&address, sizeof(address)) == length);
        assert(SSL_handle_events(listener));
        s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (!attempt) {
            char data[8];
            assert(s && SSL_read_early_data(s, data, sizeof(data), &size) == SSL_READ_EARLY_DATA_SUCCESS);
            assert(size == 4 && !memcmp(data, "once", 4));
            assert(SSL_read_early_data(s, data, sizeof(data), &size) == SSL_READ_EARLY_DATA_ERROR);
            assert(!size && SSL_get_error(s, 0) == SSL_ERROR_WANT_READ);
            SSL_free(s);
        } else {
            assert(!s && !SSL_get_accept_connection_queue_len(listener));
        }
    }
    SSL_free(c);
    BIO_free(capture);
    SSL_SESSION_free(ticket);
    SSL_CTX_free(ctx);
    SSL_free(listener);
    closesocket(a);
    closesocket(b);
    closesocket(fd);
    puts("QUIC 0-RTT replay rejected on the same and a second connection");
}

enum early_policy { ACCEPT_EARLY, DISABLE_EARLY, EXPIRE_TICKET };

static void early_data_test(const char *group, const char *suite, enum early_policy policy) {
    int reject = policy != ACCEPT_EARLY;
    udp_socket fd = udp(), first = udp(), second = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, group, suite, &port, 1);
    SSL *c = client("server.example.test", group, suite);
    SSL_CTX *ctx = SSL_get_SSL_CTX(c);
    assert(SSL_CTX_up_ref(ctx));
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL *s = loopback_handshake(listener, first, port, c);
    SSL_SESSION *ticket = SSL_get1_session(c);
    assert(ticket && SSL_SESSION_get_max_early_data(ticket) == UINT32_MAX);
    SSL_free(c);
    SSL_free(s);
    closesocket(first);
    if (policy == DISABLE_EARLY) assert(SSL_CTX_set_max_early_data(SSL_get_SSL_CTX(listener), 0));
    if (policy == EXPIRE_TICKET) SSL_CTX_flush_sessions(SSL_get_SSL_CTX(listener), 0);

    c = SSL_new(ctx);
    BIO_ADDR *target = loopback(port);
    assert(c && SSL_set_fd(c, (int)second) && SSL_set_blocking_mode(c, 0));
    assert(SSL_set1_initial_peer_addr(c, target) && SSL_set1_host(c, "server.example.test"));
    assert(SSL_set_tlsext_host_name(c, "server.example.test") && SSL_set_session(c, ticket));
    BIO_ADDR_free(target);
    size_t written, count;
    assert(SSL_write_early_data(c, "early", 5, &written) && written == 5);
    assert(!SSL_is_init_finished(c) && !SSL_SESSION_is_resumable(ticket));
    assert(SSL_stream_conclude(c, 0));
    SSL *uni = SSL_new_stream(c, SSL_STREAM_FLAG_UNI);
    assert(uni && SSL_get_stream_id(uni) == 2);
    assert(SSL_write_early_data(uni, "second", 6, &written) && written == 6);
    assert(SSL_stream_conclude(uni, 0));
    assert(SSL_handle_events(listener));
    s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    char data[16];
    if (reject) {
        assert(!s);
    } else {
        assert(s && !SSL_is_init_finished(s));
        assert(SSL_set_incoming_stream_policy(s, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0));
        assert(SSL_read_early_data(s, data, sizeof(data), &count) == SSL_READ_EARLY_DATA_SUCCESS);
        assert(count == 5 && !memcmp(data, "early", 5));
    }
    for (int turn = 0; turn < 100 && (!s || !SSL_is_init_finished(s)); turn++) {
        assert(SSL_handle_events(c) && SSL_handle_events(listener));
        if (!s) s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    }
    assert(s && SSL_is_init_finished(c) && SSL_is_init_finished(s));
    assert(SSL_handle_events(c) && SSL_handle_events(listener));
    assert(SSL_session_reused(c) == (policy != EXPIRE_TICKET));
    assert(SSL_session_reused(s) == (policy != EXPIRE_TICKET));
    assert(SSL_get_verify_result(c) == X509_V_OK);
    int expected = reject ? SSL_EARLY_DATA_REJECTED : SSL_EARLY_DATA_ACCEPTED;
    assert(SSL_get_early_data_status(c) == expected && SSL_get_early_data_status(s) == expected);
    assert(SSL_read_early_data(s, data, sizeof(data), &count) == SSL_READ_EARLY_DATA_FINISH && !count);
    if (reject) {
        assert(SSL_set_incoming_stream_policy(s, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0));
        assert(SSL_set_default_stream_mode(s, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
        assert(SSL_read(s, data, sizeof(data)) == 5 && !memcmp(data, "early", 5));
    }
    assert(SSL_read(s, data, sizeof(data)) == 0);
    SSL *received = SSL_accept_stream(s, SSL_ACCEPT_STREAM_NO_BLOCK);
    assert(received && SSL_get_stream_id(received) == 2);
    assert(SSL_read(received, data, sizeof(data)) == 6 && !memcmp(data, "second", 6));
    assert(SSL_read(received, data, sizeof(data)) == 0);
    assert(!SSL_get_accept_stream_queue_len(s));
    SSL_free(received);
    SSL_free(uni);
    SSL_free(s);
    SSL_free(c);
    SSL_SESSION_free(ticket);
    SSL_CTX_free(ctx);
    SSL_free(listener);
    closesocket(second);
    closesocket(fd);
    printf("QUIC 0-RTT %s passed for %s %s\n", policy == EXPIRE_TICKET ? "full handshake fallback" :
           reject ? "retransmission" : "acceptance", group, suite);
}

static void resumption_test(const char *group, const char *suite) {
    udp_socket fd = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, group, suite, &port, 0);
    SSL *c = client("server.example.test", group, suite);
    SSL_CTX *ctx = SSL_get_SSL_CTX(c);
    assert(SSL_CTX_up_ref(ctx));
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_SESSION *ticket = NULL;
    for (int resumed = 0; resumed <= 1; resumed++) {
        udp_socket peer = udp();
        if (resumed) {
            c = SSL_new(ctx);
            assert(c && SSL_set_blocking_mode(c, 0) && SSL_set1_host(c, "server.example.test"));
            assert(SSL_set_tlsext_host_name(c, "server.example.test") && SSL_set_session(c, ticket));
        }
        SSL *s = loopback_handshake(listener, peer, port, c);
        assert(SSL_session_reused(c) == resumed && SSL_session_reused(s) == resumed);
        assert(SSL_get_verify_result(c) == X509_V_OK);
        check_negotiation(c, group, suite);
        check_negotiation(s, group, suite);
        if (ticket) {
            assert(!SSL_SESSION_is_resumable(ticket));
            SSL_SESSION_free(ticket);
        }
        ticket = SSL_get1_session(c);
        assert(ticket && SSL_SESSION_is_resumable(ticket) && !SSL_SESSION_get_max_early_data(ticket));
        assert(SSL_CTX_sess_number(SSL_get_SSL_CTX(listener)) == 1);
        assert(SSL_set_default_stream_mode(c, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
        assert(SSL_set_default_stream_mode(s, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
        char data[5];
        assert(SSL_write(c, "hello", 5) == 5 && SSL_handle_events(listener));
        assert(SSL_read(s, data, 5) == 5 && !memcmp(data, "hello", 5));
        assert(SSL_write(s, "world", 5) == 5 && SSL_handle_events(c));
        assert(SSL_read(c, data, 5) == 5 && !memcmp(data, "world", 5));
        SSL_free(c);
        SSL_free(s);
        closesocket(peer);
    }
    SSL *wrong = SSL_new(ctx);
    assert(wrong && SSL_set_session(wrong, ticket));
    assert(SSL_set1_host(wrong, "other.example.test") && SSL_set_tlsext_host_name(wrong, "other.example.test"));
    assert(SSL_connect(wrong) < 0 && SSL_SESSION_is_resumable(ticket));
    SSL_free(wrong);
    wrong = SSL_new(ctx);
    assert(wrong && SSL_set_session(wrong, ticket));
    assert(SSL_set1_host(wrong, "server.example.test") && SSL_set_tlsext_host_name(wrong, "server.example.test"));
    assert(!SSL_set_alpn_protos(wrong, (const unsigned char *)"\x03" "alt", 4));
    assert(SSL_connect(wrong) < 0 && SSL_SESSION_is_resumable(ticket));
    SSL_free(wrong);
    SSL_SESSION_free(ticket);
    SSL_CTX_free(ctx);
    SSL_free(listener);
    closesocket(fd);
    printf("QUIC 1-RTT resumption, ticket renewal and identity checks passed for %s %s\n", group, suite);
}

static void negotiation_test(const char *client_groups, const char *server_groups, const char *suite, const char *expected) {
    udp_socket fd = udp(), peer = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, server_groups, suite, &port, 0);
    SSL *client_ssl;
    fprintf(stderr, "QUIC loopback %s %s %s\n", client_groups, server_groups, suite);
    SSL *server_ssl = connect_loopback(listener, peer, port, &client_ssl, client_groups, suite);
    check_negotiation(client_ssl, expected, suite);
    check_negotiation(server_ssl, expected, suite);
    assert(SSL_set_default_stream_mode(client_ssl, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
    assert(SSL_set_default_stream_mode(server_ssl, SSL_DEFAULT_STREAM_MODE_AUTO_BIDI));
    assert(SSL_write(client_ssl, "client", 6) == 6);
    assert(SSL_handle_events(listener));
    char data[6];
    assert(SSL_read(server_ssl, data, 6) == 6 && !memcmp(data, "client", 6));
    assert(SSL_write(server_ssl, "server", 6) == 6);
    assert(SSL_handle_events(client_ssl));
    assert(SSL_read(client_ssl, data, 6) == 6 && !memcmp(data, "server", 6));
    SSL_free(client_ssl);
    SSL_free(server_ssl);
    SSL_free(listener);
    closesocket(fd);
    closesocket(peer);
    printf("QUIC loopback negotiated %s %s\n", expected, suite);
}

static void credit_test(enum stream_case mode) {
    int uni = mode == UNIDIRECTIONAL;
    udp_socket fd = udp(), peer = udp();
    unsigned short port;
    SSL *listener = loopback_listener(fd, NULL, NULL, &port, 0);
    SSL *c;
    SSL *s = connect_loopback(listener, peer, port, &c, "X25519", NULL);
    if (mode == BIDIRECTIONAL) {
        shared_deadline(listener, s, port);
        assert(SSL_handle_events(c) && SSL_handle_events(listener));
    }
    if (mode == DEFAULT_UNIDIRECTIONAL) {
        default_uni_test(c, s);
        SSL_free(c);
        SSL_free(s);
        SSL_free(listener);
        closesocket(fd);
        closesocket(peer);
        return;
    }
    SSL *out[4], *in[4];
    for (int i = 0; i < 4; i++) {
        uint64_t id = (uint64_t)i * 4 + (uni ? 2 : 0);
        out[i] = uni ? one_way(c, 0, id) : open_stream(c, 0, id);
        assert(SSL_write(out[i], "x", 1) == 1);
    }
    uint64_t flags = SSL_STREAM_FLAG_NO_BLOCK | (uni ? SSL_STREAM_FLAG_UNI : 0);
    assert(!SSL_new_stream(c, flags) && SSL_get_error(c, 0) == SSL_ERROR_WANT_READ);
    assert(SSL_handle_events(listener) && SSL_get_accept_stream_queue_len(s) == 4);
    for (int i = 0; i < 4; i++) {
        uint64_t id = (uint64_t)i * 4 + (uni ? 2 : 0);
        in[i] = uni ? one_way(s, 1, id) : open_stream(s, 1, id);
    }
    assert(!SSL_accept_stream(s, SSL_ACCEPT_STREAM_NO_BLOCK));
    char byte;
    assert(SSL_read(in[0], &byte, 1) == 1 && byte == 'x');
    assert(SSL_stream_conclude(out[0], 0) && SSL_read(in[0], &byte, 1) == 0);
    if (!uni) assert(SSL_stream_conclude(in[0], 0) && SSL_read(out[0], &byte, 1) == 0);
    SSL_free(out[0]);
    SSL_free(in[0]);
    SSL *replacement = NULL;
    for (int turn = 0; turn < 100 && !replacement; turn++) {
        assert(SSL_handle_events(listener) && SSL_handle_events(c));
        replacement = SSL_new_stream(c, flags);
    }
    uint64_t id = uni ? 18 : 16;
    assert(replacement && SSL_get_stream_id(replacement) == id);
    assert(SSL_write(replacement, "y", 1) == 1);
    SSL *received = uni ? one_way(s, 1, id) : open_stream(s, 1, id);
    assert(SSL_read(received, &byte, 1) == 1 && byte == 'y');
    assert(SSL_read(in[3], &byte, 1) == 1 && byte == 'x');
    if (uni) {
        // Release a receive-only handle before FIN to signal STOP_SENDING.
        SSL_free(in[1]);
        in[1] = NULL;
        assert(SSL_handle_events(c));
        assert(SSL_get_stream_write_state(out[1]) == SSL_STREAM_STATE_RESET_REMOTE);
        uint64_t code = 0;
        assert(SSL_get_stream_write_error_code(out[1], &code) == 1 && code == 0);
        assert(SSL_handle_events(listener) && SSL_handle_events(c));
        SSL_free(out[1]);
        out[1] = NULL;
        assert(SSL_handle_events(listener) && SSL_handle_events(c));
        assert(SSL_set_incoming_stream_policy(s, SSL_INCOMING_STREAM_POLICY_REJECT, 0x123));
        SSL *denied = one_way(c, 0, 22);
        assert(SSL_write(denied, "z", 1) == 1);
        assert(SSL_handle_events(listener) && !SSL_get_accept_stream_queue_len(s));
        assert(SSL_handle_events(c));
        assert(SSL_get_stream_write_error_code(denied, &code) == 1 && code == 0x123);
        SSL_free(denied);
        // Exhausting the one-way stream budget must not spend bidi credit.
        SSL *bidi = open_stream(c, 0, 0);
        SSL_free(bidi);
    }
    assert(SSL_shutdown(c) == 1);
    SSL_free(replacement);
    SSL_free(received);
    for (int i = 1; i < 4; i++) {
        SSL_free(in[i]);
        SSL_free(out[i]);
    }
    SSL_free(c);
    SSL_free(s);
    SSL_free(listener);
    closesocket(fd);
    closesocket(peer);
    printf("English QUIC %s stream-limit exhaustion and credit renewal passed\n", uni ? "unidirectional" : "bidirectional");
}

static void blocked_flight(void) {
    BIO *a, *b;
    assert(BIO_new_bio_dgram_pair(&a, 2048, &b, 2048));
    unsigned char packet[1200] = {0};
    assert(BIO_write(a, packet, sizeof(packet)) == sizeof(packet));
    SSL *ssl = client("server.example.test", "X25519", NULL);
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
    SSL *ssl = client(host, group, NULL);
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
    int sent = 0, expired = 0, probed = 0;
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
            if (lost) {
                if (!probed) {
                    if (!SSL_bhash_quic_probe(ssl, (int)fd, NULL)) continue;
                    probed = 1;
                    continue;
                }
                if (SSL_bhash_quic_path_status(ssl) != BHASH_QUIC_PATH_VALIDATED) continue;
                udp_socket other = udp();
                assert(!SSL_bhash_quic_probe(ssl, (int)other, NULL));
                closesocket(other);
                puts("QUIC path challenge answered by OpenSSL and migration policy respected");
            }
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
        credit_test(BIDIRECTIONAL);
        credit_test(UNIDIRECTIONAL);
        credit_test(DEFAULT_UNIDIRECTIONAL);
        migration_test();
        replay_test();
        early_data_test("X25519", "TLS_AES_128_GCM_SHA256", ACCEPT_EARLY);
        early_data_test("X25519", "TLS_AES_128_GCM_SHA256", DISABLE_EARLY);
        early_data_test("X25519", "TLS_AES_128_GCM_SHA256", EXPIRE_TICKET);
        early_data_test("MLKEM768", "TLS_AES_256_GCM_SHA384", ACCEPT_EARLY);
        early_data_test("X25519MLKEM768", "TLS_CHACHA20_POLY1305_SHA256", DISABLE_EARLY);
        resumption_test("X25519", "TLS_AES_128_GCM_SHA256");
        resumption_test("MLKEM768", "TLS_AES_256_GCM_SHA384");
        resumption_test("X25519MLKEM768", "TLS_CHACHA20_POLY1305_SHA256");
        negotiation_test("X25519", "X25519", "TLS_AES_256_GCM_SHA384", "X25519");
        negotiation_test("MLKEM768", "MLKEM768", "TLS_AES_128_GCM_SHA256", "MLKEM768");
        negotiation_test("X25519:MLKEM768", "MLKEM768", "TLS_AES_128_GCM_SHA256", "MLKEM768");
        negotiation_test("*X25519:*MLKEM768", "MLKEM768/X25519", "TLS_AES_128_GCM_SHA256", "MLKEM768");
        negotiation_test("X25519", "X25519", "TLS_CHACHA20_POLY1305_SHA256", "X25519");
        puts("English BIO_ADDR, datagram boundaries and TLS idle timeout passed");
#endif
#ifdef BHASH_REFERENCE
    } else if (argc == 3 && !strcmp(argv[1], "rebind")) {
        udp_socket fd = udp();
        SSL *ssl = pair_client(fd, "server.example.test", "X25519", (unsigned short)atoi(argv[2]),
                               "TLS_AES_128_GCM_SHA256");
        round_trip(ssl, "first", 0);
        round_trip(ssl, "second", 0);
        assert(SSL_write(ssl, "done", 4) == 4);
        SSL_free(ssl);
        closesocket(fd);
#else
    } else if (argc == 4 && !strcmp(argv[1], "server") && !strcmp(argv[2], "relay")) {
        rebind_relay();
#endif
    } else if ((argc == 5 || argc == 7) && !strcmp(argv[1], "pair")) {
        pair_clients((unsigned short)atoi(argv[2]), argv[3], argv[4],
                     argc == 7 ? argv[5] : "TLS_AES_128_GCM_SHA256", argc == 7 ? argv[6] : NULL);
    } else {
        assert(argc == 4 || argc == 6);
        if (!strcmp(argv[1], "server"))
            serve(argv[2], argv[3], argc == 6 ? argv[4] : NULL, argc == 6 ? argv[5] : NULL);
#ifndef BHASH_REFERENCE
        else exchange((unsigned short)atoi(argv[1]), argv[2], argv[3], !strcmp(argv[3], "X25519"));
#else
        else return 1;
#endif
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
