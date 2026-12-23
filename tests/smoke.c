#include "bhashopenssl.h"
#include <stddef.h>

_Noreturn void bhash_smoke_exit(int status);
#define assert(condition) do { if (!(condition)) bhash_smoke_exit(__LINE__ % 255 + 1); } while (0)

static int equal_bytes(const unsigned char *a, const unsigned char *b, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static void memory_smoke(void)
{
    unsigned char data[200];
    unsigned char result[300];
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (unsigned char)i;
    bhash_bio view = bhash_bio_new_view((uintptr_t)data, sizeof(data));
    assert(view && bhash_bio_read(view, (uintptr_t)(data + 1), sizeof(data) - 1) == sizeof(data) - 1);
    for (size_t i = 1; i < sizeof(data); i++)
        assert(data[i] == i - 1);
    bhash_bio_free(view);

    bhash_bio bio = bhash_bio_new();
    assert(bio && bhash_bio_write(bio, (uintptr_t)data, sizeof(data)) == sizeof(data));
    assert(bhash_bio_read(bio, (uintptr_t)result, 100) == 100 && equal_bytes(result, data, 100));
    assert(bhash_bio_write(bio, (uintptr_t)data, sizeof(data)) == sizeof(data));
    assert(bhash_bio_read(bio, (uintptr_t)result, sizeof(result)) == sizeof(result));
    assert(equal_bytes(result, data + 100, 100) && equal_bytes(result + 100, data, sizeof(data)));
    bhash_bio_free(bio);
}

static void tls_smoke(void)
{
    /* Fixed bytes for an offline constructor test that sends no records. */
    static const unsigned char key[32] = {1};
    static const unsigned char entropy[64] = {2};
    static const unsigned char identity[] = "smoke";
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 tls = bhash_tls13_new((uintptr_t)key, (uintptr_t)identity,
                                     sizeof(identity) - 1, (uintptr_t)entropy, input, output);
    assert(tls && bhash_bio_pending(output) > 0);
    int64_t hello_size = bhash_bio_pending(output);
    assert(bhash_tls13_step(tls) == 0);
    unsigned char plain = 0;
    assert(bhash_tls13_read(tls, (uintptr_t)&plain, 1) == BHASH_TLS13_ERROR);
    assert(bhash_tls13_write(tls, (uintptr_t)identity, 1) == BHASH_TLS13_ERROR);
    assert(bhash_tls13_early_status(tls) == BHASH_TLS13_EARLY_NOT_OFFERED);
    assert(bhash_tls13_write_early(tls, (uintptr_t)identity, 1) == BHASH_TLS13_ERROR);
    assert(bhash_tls13_session_max_early_data(0) == 0);
    assert(bhash_tls13_resume_early(0, (uintptr_t)entropy, input, output) == 0);
    assert(bhash_tls13_shutdown(tls) == BHASH_TLS13_ERROR);
    bhash_tls13_free(tls);
    assert(bhash_bio_reset(output) == 1);
    tls = bhash_tls13_new_ex((uintptr_t)key, (uintptr_t)identity,
                            sizeof(identity) - 1, (uintptr_t)entropy, input, output,
                            BHASH_TLS13_CLIENT_DEFER_KEY_SHARE);
    assert(tls && bhash_bio_pending(output) == hello_size - 36);
    bhash_tls13_free(tls);
    assert(bhash_bio_reset(output) == 1);
    static const unsigned char malformed_der[] = {0x30, 0x81};
    static const unsigned char dns[] = "server.example.test";
    assert(bhash_tls13_new_x509((uintptr_t)malformed_der, sizeof(malformed_der),
                                (uintptr_t)dns, sizeof(dns) - 1, 1780000000,
                                (uintptr_t)entropy, input, output) == 0);
    assert(bhash_bio_pending(output) == 0);
    tls = bhash_tls13_server_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                                 (uintptr_t)entropy, input, output);
    assert(tls && bhash_tls13_step(tls) == 0 && bhash_bio_pending(output) == 0);
    const unsigned char peer_binding[32] = {3};
    assert(bhash_tls13_server_enable_stateless_retry(tls, (uintptr_t)key, (uintptr_t)peer_binding) == 1);
    assert(bhash_tls13_server_sessions_new(0, 60) == 0);
    assert(bhash_tls13_server_sessions_new(1025, 60) == 0);
    assert(bhash_tls13_server_sessions_new(1, 0) == 0);
    assert(bhash_tls13_server_sessions_new(1, 604801) == 0);
    bhash_tls13_server_sessions sessions = bhash_tls13_server_sessions_new(1, 60);
    assert(sessions && bhash_tls13_server_enable_resumption(tls, sessions) == 0);
    assert(bhash_tls13_server_set_early_data(tls, 42) == 0);
    assert(bhash_tls13_read_early(tls, (uintptr_t)&plain, 1) == 0);
    assert(bhash_tls13_server_require_client_cert(tls, (uintptr_t)malformed_der,
                                                sizeof(malformed_der), 1780000000) == 0);
    unsigned char fingerprint[32] = {0xa5};
    assert(bhash_tls13_server_client_cert_sha256(tls, (uintptr_t)fingerprint) == 0);
    assert(bhash_tls13_server_early_client_cert_sha256(tls, (uintptr_t)fingerprint) == 0);
    assert(bhash_tls13_server_enable_post_handshake_auth(tls) == 0);
    assert(bhash_tls13_server_post_handshake_auth_status(tls) == BHASH_TLS13_POST_HANDSHAKE_AUTH_UNAVAILABLE);
    assert(bhash_tls13_server_request_client_cert(tls, (uintptr_t)malformed_der,
                                               sizeof(malformed_der), 1780000000,
                                               (uintptr_t)entropy) == 0);
    assert(fingerprint[0] == 0xa5);
    bhash_tls13_server_sessions_free(sessions);
    bhash_tls13_free(tls);
    const bhash_tls13_der_certificate malformed_chain[] = {
        {(uintptr_t)malformed_der, sizeof(malformed_der)}
    };
    assert(bhash_tls13_server_new_x509((uintptr_t)malformed_chain, 1, (uintptr_t)key,
                                       (uintptr_t)entropy, input, output) == 0);
    assert(bhash_bio_pending(output) == 0);
    bhash_bio_free(input);
    bhash_bio_free(output);
}

int bhash_smoke_main(void)
{
    const char input[] = "-----BEGIN TEST-----\nAAEC/w==\n-----END TEST-----\n";
    const unsigned char expected[] = {0, 1, 2, 255};
    bhash_bio bio = bhash_bio_new();
    assert(bio != 0);
    assert(bhash_bio_write(bio, (uintptr_t)input, sizeof(input) - 1) == sizeof(input) - 1);
    bhash_pem pem = bhash_pem_read(bio);
    assert(pem != 0);
    assert(equal_bytes((const unsigned char *)bhash_pem_name(pem), (const unsigned char *)"TEST", 5));
    assert(*(const unsigned char *)bhash_pem_header(pem) == 0);
    assert(bhash_pem_length(pem) == sizeof(expected));
    assert(equal_bytes((const unsigned char *)bhash_pem_data(pem), expected, sizeof(expected)));
    assert(bhash_bio_pending(bio) == 0);
    bhash_pem_free(pem);
    bhash_bio_free(bio);
    memory_smoke();
    tls_smoke();
    bhash_tls13_server_ticket_keyring ring = bhash_tls13_server_ticket_keyring_new_auto(60, 180);
    assert(ring && bhash_tls13_server_ticket_keyring_maintain(ring) == 1);
    bhash_tls13_server_ticket_keyring_free(ring);
    const bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    int64_t listener = bhash_tcp_listen(&endpoint, 1);
    assert(listener >= 0 && bhash_tcp_local_port(listener) > 0);
    assert(bhash_tcp_accept(listener) == BHASH_TCP_WANT_READ);
    bhash_epoll loop = bhash_epoll_new(1);
    bhash_epoll_event event;
    assert(loop && bhash_epoll_ctl(loop, BHASH_EPOLL_ADD, listener, BHASH_EPOLL_READ, 1) == 1);
    assert(bhash_epoll_wait(loop, &event, 1, 0) == 0);
    bhash_tcp_endpoint peer = endpoint;
    peer.port = (uint16_t)bhash_tcp_local_port(listener);
    int64_t client;
    int64_t connecting = bhash_tcp_connect(&peer, &client);
    assert(connecting == 1 || connecting == BHASH_TCP_WANT_WRITE);
    assert(bhash_epoll_wait(loop, &event, 1, 1000) == 1);
    assert(event.token == 1 && (event.events & BHASH_EPOLL_READ) != 0);
    int64_t accepted = bhash_tcp_accept(listener);
    assert(accepted >= 0 && bhash_tcp_connect_finish(client) == 1);
    assert(bhash_epoll_ctl(loop, BHASH_EPOLL_DELETE, listener, 0, 0) == 1);
    const unsigned char key[32] = {1}, entropy[64] = {2}, identity[] = "timeout";
    bhash_bio wire = bhash_bio_new_tcp(accepted, 1);
    assert(wire);
    bhash_tls13 server = bhash_tls13_server_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                                               (uintptr_t)entropy, wire, wire);
    assert(server && bhash_tls13_epoll_add_timed(loop, server, BHASH_EPOLL_READ, 2, 20, 0) == 1);
    assert(bhash_epoll_wait(loop, &event, 1, -1) == 1);
    assert(event.token == 2 && event.events == BHASH_EPOLL_HANDSHAKE_TIMEOUT);
    bhash_tls13_free(server);
    bhash_bio_free(wire);
    assert(bhash_tcp_close(client) == 1);
    bhash_epoll_free(loop);
    assert(bhash_tcp_close(listener) == 1);
    return 0;
}
