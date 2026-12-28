// Exercise real OpenSSL TLS 1.3 over Bhash QUIC CRYPTO streams. OpenSSL's
// built-in QUIC connection API is exercised separately over UDP.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <bhashopenssl.h>
#include <openssl/ssl.h>
#ifdef _WIN32
// The Windows reference is a DLL without the OpenSSL development headers.
typedef struct { int function_id; void (*function)(void); } OSSL_DISPATCH;
extern int SSL_set_quic_tls_early_data_enabled(SSL *, int);
extern int SSL_set_quic_tls_cbs(SSL *, const OSSL_DISPATCH *, void *);
extern int SSL_set_quic_tls_transport_params(SSL *, const unsigned char *, size_t);
extern void SSL_set_shutdown(SSL *, int);
extern long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
extern long SSL_ctrl(SSL *, int, long, void *);
#define SSL_CTX_set1_groups_list(ctx, names) SSL_CTX_ctrl(ctx, 92, 0, (void *)(names))
#define SSL_CTX_set_session_cache_mode(ctx, mode) SSL_CTX_ctrl(ctx, 44, mode, NULL)
#define SSL_set_tlsext_host_name(ssl, name) SSL_ctrl(ssl, 55, 0, (void *)(name))
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND 2001
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD 2002
#define OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD 2003
#define OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET 2004
#define OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS 2005
#define OSSL_FUNC_SSL_QUIC_TLS_ALERT 2006
#define OSSL_RECORD_PROTECTION_LEVEL_EARLY 1
#define OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE 2
#define OSSL_RECORD_PROTECTION_LEVEL_APPLICATION 3
#else
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#endif
#include "quic_fixture.h"
#include "quic_early_reference.h"

extern int64_t bhash_test_quic_setup(bhash_quic, uintptr_t);
extern int64_t bhash_test_quic_feed(bhash_quic, int64_t, uintptr_t, int64_t);
extern int64_t bhash_test_quic_pull(bhash_quic, int64_t, uintptr_t);
extern int64_t bhash_compat_enable_tickets(bhash_tls13, uintptr_t, uintptr_t, int64_t, int64_t);
extern bhash_quic bhash_compat_quic_resume(bhash_tls13_session, uintptr_t, uintptr_t, uintptr_t);
extern int64_t bhash_compat_reused(bhash_tls13);

extern int64_t bhash_compat_quic_open(bhash_quic, int64_t);
extern int64_t bhash_compat_quic_read(bhash_quic, int64_t, uintptr_t, int64_t, int64_t);
extern int64_t bhash_compat_quic_write(bhash_quic, int64_t, uintptr_t, int64_t);
extern int64_t bhash_compat_quic_stream(bhash_quic, int64_t, uintptr_t);
extern int64_t bhash_compat_quic_transport(bhash_quic, uintptr_t);
extern int64_t bhash_compat_quic_early(bhash_quic);

struct bridge {
    bhash_quic peer;
    int level[2];
    int params_seen;
    int early_packet_seen;
    unsigned char params[40];
    unsigned char packet[1200];
    unsigned char buffer[32768];
    size_t pending;
};

static void deliver_early(struct bridge *b) {
    if (!b->packet[0] || !bhash_compat_quic_early(b->peer)) return;
    assert(bhash_quic_receive(b->peer, (uintptr_t)b->packet, 52) == 1);
    assert(bhash_quic_receive(b->peer, (uintptr_t)b->packet, 52) == 0);
    assert(bhash_compat_quic_open(b->peer, 1) == 0);
    unsigned char data[8];
    assert(bhash_compat_quic_read(b->peer, 0, (uintptr_t)data, sizeof(data), 1) == 5);
    assert(!memcmp(data, "early", 5));
    assert(!bhash_compat_quic_read(b->peer, 0, (uintptr_t)data, sizeof(data), 1));
    b->packet[0] = 0;
    b->early_packet_seen = 1;
}

static int send_crypto(SSL *ssl, const unsigned char *data, size_t size, size_t *used, void *arg) {
    (void)ssl;
    struct bridge *b = arg;
    if (!bhash_test_quic_feed(b->peer, b->level[1], (uintptr_t)data, size)) {
        fprintf(stderr, "Bhash rejected CRYPTO level %d, message %d, length %zu\n",
                b->level[1], size ? data[0] : -1, size);
        return 0;
    }
    if (!b->level[1]) deliver_early(b);
    *used = size;
    return 1;
}

static int receive_crypto(SSL *ssl, const unsigned char **data, size_t *size, void *arg) {
    (void)ssl;
    struct bridge *b = arg;
    assert(!b->pending);
    b->pending = bhash_test_quic_pull(b->peer, b->level[0], (uintptr_t)b->buffer);
    *data = b->buffer;
    *size = b->pending;
    return 1;
}

static int release_crypto(SSL *ssl, size_t size, void *arg) {
    (void)ssl;
    struct bridge *b = arg;
    assert(size == b->pending);
    b->pending = 0;
    return 1;
}

static int change_level(SSL *ssl, uint32_t level, int direction,
                        const unsigned char *secret, size_t size, void *arg) {
    (void)ssl;
    struct bridge *b = arg;
    assert(secret && size == 32 && (direction == 0 || direction == 1));
    if (level == OSSL_RECORD_PROTECTION_LEVEL_EARLY) {
        if (direction == 0) {
            assert(bhash_quic_next(b->peer, (uintptr_t)b->packet, sizeof(b->packet)) == 52);
            early_packet(b->packet, secret, 0);
            assert(!memcmp(b->packet + 27, "\x0e\x00\x00\x05" "early", 9));
            b->early_packet_seen = 1;
        } else {
            unsigned char ids[16];
            assert(bhash_compat_quic_stream(b->peer, -1, (uintptr_t)ids));
            memcpy(b->packet, "\xd1\x00\x00\x00\x01\x08", 6);
            memcpy(b->packet + 6, ids, 8);
            b->packet[14] = 8;
            memcpy(b->packet + 15, b->params + 2, 8);
            memcpy(b->packet + 23, "\x40\x1b\x00\x00\x0e\x00\x00\x05" "early", 13);
            early_packet(b->packet, secret, 1);
            deliver_early(b);
        }
        return 1;
    }
    assert(level == OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE ||
           level == OSSL_RECORD_PROTECTION_LEVEL_APPLICATION);
    b->level[direction] = level == OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE ? 1 : 2;
    return 1;
}

static int received_params(SSL *ssl, const unsigned char *data, size_t size, void *arg) {
    (void)ssl;
    struct bridge *b = arg;
    assert(data && size && !b->params_seen);
    b->params_seen = 1;
    return 1;
}

static int alert(SSL *ssl, unsigned char code, void *arg) {
    (void)ssl;
    (void)arg;
    fprintf(stderr, "OpenSSL QUIC TLS alert %u\n", code);
    return 1;
}

static const OSSL_DISPATCH callbacks[] = {
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))send_crypto},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))receive_crypto},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))release_crypto},
    {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))change_level},
    {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))received_params},
    {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))alert},
    {0, NULL}
};

static int64_t save_ticket(uintptr_t context, const void *data, int64_t event, const void *info) {
    (void)info;
    bhash_tls13_session *ticket = (bhash_tls13_session *)context;
    assert(event == 1 && data);
    if (*ticket) bhash_tls13_session_free(*ticket);
    *ticket = (uintptr_t)data;
    return 1;
}

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *len,
                       const unsigned char *in, unsigned int size, void *arg) {
    (void)ssl;
    (void)arg;
    assert(size == 11 && !memcmp(in, "\x0a" "bhash-test", 11));
    *out = in + 1;
    *len = 10;
    return SSL_TLSEXT_ERR_OK;
}

static void exchange(int openssl_server, int early) {
    SSL_CTX *ctx = SSL_CTX_new(openssl_server ? TLS_server_method() : TLS_client_method());
    assert(ctx && SSL_CTX_set1_groups_list(ctx, "X25519"));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256"));
    bhash_tls13_server_sessions cache = 0;
    uint64_t limits[8] = {0};
    if (early && openssl_server) assert(SSL_CTX_set_max_early_data(ctx, UINT32_MAX));
    if (openssl_server) {
        assert(SSL_CTX_use_certificate_chain_file(ctx, "compat-chain.pem"));
        assert(SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM));
        SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        assert(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        assert(!SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)"\x0a" "bhash-test", 11));
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
        cache = bhash_tls13_server_sessions_new(4, 300);
        assert(cache);
    }

    bhash_tls13_session native_ticket = 0;
    SSL_SESSION *reference_ticket = NULL;
    // On the third connection change the client's initial_max_data. The
    // Bhash server must fall back to a certificate handshake.
    for (int round = 0; round < (openssl_server || early ? 2 : 3); round++) {
        struct bridge b = {0};
        SSL *ssl = SSL_new(ctx);
        assert(ssl);
        if (openssl_server) {
            SSL_set_accept_state(ssl);
            b.peer = native_ticket ? bhash_compat_quic_resume(native_ticket, early ? (uintptr_t)limits : 0,
                                                             (uintptr_t)"compat-ca.pem", 0)
                                   : client_new("server.example.test", BHASH_TLS13_X25519);
            if (native_ticket) bhash_tls13_session_free(native_ticket);
            native_ticket = 0;
            assert(b.peer && bhash_compat_enable_tickets(b.peer, (uintptr_t)save_ticket,
                                                        (uintptr_t)&native_ticket, 0, 0));
        } else {
            SSL_set_connect_state(ssl);
            assert(SSL_set1_host(ssl, "server.example.test"));
            assert(SSL_set_tlsext_host_name(ssl, "server.example.test"));
            if (reference_ticket) {
                assert(SSL_SESSION_is_resumable(reference_ticket));
                assert(SSL_set_session(ssl, reference_ticket));
            }
            b.peer = server_new(0, BHASH_TLS13_X25519);
            assert(b.peer && bhash_tls13_server_enable_resumption(b.peer, cache));
            if (early) assert(bhash_tls13_server_set_early_data(b.peer, UINT32_MAX));
        }
        size_t size = bhash_test_quic_setup(b.peer, (uintptr_t)b.params);
        assert(size <= sizeof(b.params));
        if (round == 2) b.params[19] = 1;
        if (early && round && openssl_server) {
            assert(bhash_compat_quic_open(b.peer, 0) == 0);
            assert(bhash_compat_quic_write(b.peer, 0, (uintptr_t)"early", 5) == 5);
        }
        assert(SSL_set_quic_tls_cbs(ssl, callbacks, &b));
        assert(SSL_set_quic_tls_transport_params(ssl, b.params, size));
        // OpenSSL requires an early-capable ticket before a client can opt in.
        if (early && (openssl_server || round)) assert(SSL_set_quic_tls_early_data_enabled(ssl, 1));

        for (int step = 0; step < 8; step++) {
            int result = SSL_do_handshake(ssl);
            if (result == 1 && SSL_is_init_finished(ssl)) break;
            if (result == 1) continue;
            if (SSL_get_error(ssl, result) != SSL_ERROR_WANT_READ) {
#ifndef _WIN32
                ERR_print_errors_fp(stderr);
#endif
                assert(0);
            }
        }
        assert(SSL_is_init_finished(ssl) && bhash_quic_status(b.peer) == 1);
        assert(b.params_seen && b.level[0] == 2 && b.level[1] == 2);
        printf("OpenSSL %s, round %d, resumed OpenSSL=%d Bhash=%lld\n",
                openssl_server ? "server" : "client", round, SSL_session_reused(ssl),
                (long long)bhash_compat_reused(b.peer));
        assert(SSL_session_reused(ssl) == (round == 1));
        assert(bhash_compat_reused(b.peer) == (round == 1));
        if (early && round) {
            assert(SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED);
            assert(bhash_tls13_early_status(b.peer) == BHASH_TLS13_EARLY_ACCEPTED);
            assert(b.early_packet_seen);
        }
        if (openssl_server) {
            assert(native_ticket);
            assert(bhash_compat_quic_transport(b.peer, (uintptr_t)limits));
        } else {
            assert(SSL_get_verify_result(ssl) == 0);
            unsigned char byte;
            SSL_read(ssl, &byte, 0);
            SSL_SESSION_free(reference_ticket);
            reference_ticket = SSL_get1_session(ssl);
            assert(reference_ticket && SSL_SESSION_is_resumable(reference_ticket));
            if (early) assert(SSL_SESSION_get_max_early_data(reference_ticket) == UINT32_MAX);
        }
        // The QUIC transport owns shutdown. Preserve the client's cached
        // ticket when the TLS object is released after a clean close.
        SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
        SSL_free(ssl);
        bhash_quic_free(b.peer);
    }
    if (native_ticket) bhash_tls13_session_free(native_ticket);
    if (cache) bhash_tls13_server_sessions_free(cache);
    SSL_SESSION_free(reference_ticket);
    SSL_CTX_free(ctx);
    printf("QUIC %s passed with OpenSSL %s and Bhash %s\n",
           early ? "0-RTT packet protection" : "1-RTT resumption",
           openssl_server ? "server" : "client", openssl_server ? "client" : "server");
}

int main(void) {
    exchange(0, 0);
    exchange(1, 0);
    exchange(0, 1);
    exchange(1, 1);
    return 0;
}
