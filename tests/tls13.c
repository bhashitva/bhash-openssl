#define _POSIX_C_SOURCE 200809L
#include "bhashopenssl.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

struct credentials {
    unsigned char psk[32];
    unsigned char identity[128];
    size_t identity_length;
    int identity_seen;
};

static time_t clock_offset;
static time_t fixed_clock;
static int ticket_entropy_unavailable;
static unsigned int ticket_entropy_requests;
#ifdef BHASH_TEST_WRAP_SYSCALL
static int ticket_entropy_interrupt_once;
static int ticket_entropy_short_once;
static int fail_mapping;
static int limit_tcp_transfer;
static int tcp_interrupt_once;
static int tcp_inject_wants;
static unsigned int tcp_reads;
static unsigned int tcp_writes;
static int connect_poll_pending_once;
static int64_t epoll_test_clock = -1;
static int blocked_send_fd = -1;
static const char *system_ca_fixture;
int64_t __real_bhash_linux_syscall(int64_t number, int64_t a, int64_t b, int64_t c,
                                    int64_t d, int64_t e, int64_t f);

int64_t __wrap_bhash_linux_syscall(int64_t number, int64_t a, int64_t b, int64_t c,
                                    int64_t d, int64_t e, int64_t f)
{
    if (number == SYS_mmap && fail_mapping)
        return -ENOMEM;
    if (system_ca_fixture && number == SYS_openat && a == AT_FDCWD &&
        strcmp((const char *)b, "/etc/ssl/certs/ca-certificates.crt") == 0)
        b = (uintptr_t)system_ca_fixture;
    if (number == SYS_sendto && a == blocked_send_fd)
        return -EAGAIN;
#ifdef SYS_poll
    int poll_now = number == SYS_poll && c == 0;
#else
    const struct timespec *timeout = (const struct timespec *)(uintptr_t)c;
    int poll_now = number == SYS_ppoll && timeout && !timeout->tv_sec && !timeout->tv_nsec;
#endif
    if (poll_now && connect_poll_pending_once) {
        connect_poll_pending_once = 0;
        return 0;
    }
    if ((limit_tcp_transfer || tcp_inject_wants) && (number == SYS_recvfrom || number == SYS_sendto)) {
        if (tcp_interrupt_once) {
            tcp_interrupt_once = 0;
            return -EINTR;
        }
        if (tcp_inject_wants) {
            unsigned int *calls = number == SYS_recvfrom ? &tcp_reads : &tcp_writes;
            if (++*calls % 3 == 0)
                return -EAGAIN;
            if (number == SYS_recvfrom && c >= 3 && c <= 5)
                c = 2;
        }
        if (limit_tcp_transfer && c > limit_tcp_transfer)
            c = limit_tcp_transfer;
    }
    if (number == SYS_getrandom) {
        ticket_entropy_requests++;
        if (ticket_entropy_unavailable)
            return -EIO;
        if (ticket_entropy_interrupt_once) {
            ticket_entropy_interrupt_once = 0;
            return -EINTR;
        }
        if (ticket_entropy_short_once && b > 8) {
            ticket_entropy_short_once = 0;
            b = 8;
        }
    }
    int64_t result = __real_bhash_linux_syscall(number, a, b, c, d, e, f);
    if (number == SYS_clock_gettime && a == CLOCK_REALTIME && result == 0) {
        struct timespec *time = (struct timespec *)(uintptr_t)b;
        if (fixed_clock != 0) {
            time->tv_sec = fixed_clock;
            time->tv_nsec = 0;
        }
        time->tv_sec += clock_offset;
    }
    if (number == SYS_clock_gettime && a == CLOCK_MONOTONIC && result == 0 && epoll_test_clock >= 0) {
        struct timespec *time = (struct timespec *)(uintptr_t)b;
        time->tv_sec = (time_t)(epoll_test_clock / 1000);
        time->tv_nsec = (long)(epoll_test_clock % 1000)*1000000;
    }
    return result;
}

static void kernel_failure_checks(void)
{
    ticket_entropy_interrupt_once = 1;
    ticket_entropy_short_once = 1;
    unsigned int requests = ticket_entropy_requests;
    bhash_tls13_server_ticket_keyring ring = bhash_tls13_server_ticket_keyring_new_auto(60, 180);
    assert(ring && ticket_entropy_requests == requests + 3);
    bhash_tls13_server_ticket_keyring_free(ring);

    const unsigned char input[128] = {1, 2, 3};
    unsigned char output[sizeof(input)];
    bhash_bio bio = bhash_bio_new();
    assert(bio && bhash_bio_write(bio, (uintptr_t)input, sizeof(input)) == sizeof(input));
    fail_mapping = 1;
    assert(bhash_bio_write(bio, (uintptr_t)input, sizeof(input)) == -1);
    fail_mapping = 0;
    assert(bhash_bio_read(bio, (uintptr_t)output, sizeof(output)) == sizeof(output));
    assert(memcmp(input, output, sizeof(input)) == 0);
    bhash_bio_free(bio);
    puts("Linux syscall failure checks passed for entropy retry and allocation rollback");
}
#endif

static void random_bytes(unsigned char *bytes, size_t length)
{
    while (length != 0) {
        ssize_t count = getrandom(bytes, length, 0);
        if (count < 0 && errno == EINTR)
            continue;
        assert(count > 0);
        bytes += count;
        length -= (size_t)count;
    }
}

static SSL_SESSION *psk_session(SSL *ssl, const unsigned char *psk)
{
    const unsigned char suite[] = {0x13, 0x03};
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, suite);
    SSL_SESSION *candidate = SSL_SESSION_new();
    if (cipher == NULL || candidate == NULL ||
        !SSL_SESSION_set1_master_key(candidate, psk, 32) ||
        !SSL_SESSION_set_cipher(candidate, cipher) ||
        !SSL_SESSION_set_protocol_version(candidate, TLS1_3_VERSION)) {
        SSL_SESSION_free(candidate);
        return NULL;
    }
    return candidate;
}

static int find_psk(SSL *ssl, const unsigned char *identity, size_t length,
                    SSL_SESSION **session)
{
    struct credentials *peer = SSL_get_app_data(ssl);
    *session = NULL;
    if (peer == NULL || length != peer->identity_length ||
        memcmp(identity, peer->identity, length) != 0)
        return 1;
    peer->identity_seen = 1;
    *session = psk_session(ssl, peer->psk);
    return *session != NULL;
}

static int use_psk(SSL *ssl, const EVP_MD *digest, const unsigned char **identity,
                   size_t *length, SSL_SESSION **session)
{
    struct credentials *local = SSL_get_app_data(ssl);
    assert(local && (digest == NULL || EVP_MD_is_a(digest, "SHA256")));
    local->identity_seen = 1;
    *identity = local->identity;
    *length = local->identity_length;
    *session = psk_session(ssl, local->psk);
    return *session != NULL;
}

static void drain_client(bhash_bio source, BIO *dest)
{
    unsigned char bytes[31];
    while (bhash_bio_pending(source) != 0) {
        int64_t count = bhash_bio_read(source, (uintptr_t)bytes, sizeof(bytes));
        assert(count > 0);
        assert(BIO_write(dest, bytes, (int)count) == count);
    }
}

enum check { GOOD, ALTERED_SERVER_FLIGHT, WRONG_PSK, ALTERED_APPLICATION_RECORD,
             CLIENT_GROUP_RETRY, CLIENT_REPEATED_RETRY };

static bhash_tls13_session resume_confirmed(SSL_CTX *ctx, bhash_tls13_session ticket);

static void server_write(SSL *server, const void *data, size_t length)
{
    size_t written = 0;
    assert(SSL_write_ex(server, data, length, &written) == 1 && written == length);
}

static void feed_server(BIO *source, bhash_bio dest)
{
    unsigned char wire[991];
    while (BIO_ctrl_pending(source) != 0) {
        int size = BIO_read(source, wire, sizeof(wire));
        assert(size > 0);
        assert(bhash_bio_write(dest, (uintptr_t)wire, size) == size);
    }
}

static void expect_client_data(bhash_tls13 client, bhash_bio input, BIO *server_out,
                               const unsigned char *expected, size_t length)
{
    size_t offset = 0;
    unsigned char wire[991], plain[537];
    for (;;) {
        int64_t count = bhash_tls13_read(client, (uintptr_t)plain, sizeof(plain));
        assert(count >= 0);
        if (count == 0) {
            if (BIO_ctrl_pending(server_out) == 0)
                break;
            int size = BIO_read(server_out, wire, sizeof(wire));
            assert(size > 0);
            assert(bhash_bio_write(input, (uintptr_t)wire, size) == size);
        } else {
            assert((size_t)count <= length - offset);
            assert(memcmp(plain, expected + offset, (size_t)count) == 0);
            offset += (size_t)count;
        }
    }
    assert(offset == length);
}

static void send_client_data(bhash_tls13 client, bhash_bio output, SSL *server,
                             const unsigned char *data, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        size_t count = length - offset;
        size_t accepted = count < 16384 ? count : 16384;
        assert(bhash_tls13_write(client, (uintptr_t)(data + offset), count) == (int64_t)accepted);
        offset += accepted;
    }
    drain_client(output, SSL_get_rbio(server));
    offset = 0;
    while (offset < length) {
        unsigned char plain[617];
        size_t read = 0;
        assert(SSL_read_ex(server, plain, sizeof(plain), &read) == 1);
        assert(read > 0 && read <= length - offset && memcmp(plain, data + offset, read) == 0);
        offset += read;
    }
}

static void exchange_application_data(bhash_tls13 client, bhash_bio input, bhash_bio output,
                                      SSL *server, int server_closes_first)
{
    BIO *server_out = SSL_get_wbio(server);
    unsigned char bulk[33019], byte = 0;
    for (size_t i = 0; i < sizeof(bulk); i++)
        bulk[i] = (unsigned char)(i * 31 + i / 13);
    assert(SSL_set_block_padding_ex(server, 64, 0) == 1);
    assert(bhash_tls13_read(client, (uintptr_t)&byte, 1) == 0);
    assert(bhash_tls13_write(client, 0, 0) == 0 && bhash_bio_pending(output) == 0);
    server_write(server, bulk, sizeof(bulk));
    expect_client_data(client, input, server_out, bulk, sizeof(bulk));
    send_client_data(client, output, server, bulk, sizeof(bulk));

    // Reading a byte from a record must not lose its remaining plaintext when writing.
    server_write(server, bulk, 1000);
    feed_server(server_out, input);
    assert(bhash_tls13_read(client, (uintptr_t)&byte, 1) == 1 && byte == bulk[0]);
    send_client_data(client, output, server, bulk, 1337);
    expect_client_data(client, input, server_out, bulk + 1, 999);

    // OpenSSL sends both kinds of KeyUpdate, followed by data on the new epoch.
    assert(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED) == 1);
    server_write(server, bulk, 73);
    expect_client_data(client, input, server_out, bulk, 73);
    assert(bhash_bio_pending(output) > 0);
    send_client_data(client, output, server, bulk, 99);
    assert(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED) == 1);
    server_write(server, bulk, 33);
    expect_client_data(client, input, server_out, bulk, 33);
    assert(bhash_bio_pending(output) == 0);

    if (server_closes_first) {
        assert(SSL_shutdown(server) == 0);
        feed_server(server_out, input);
        assert(bhash_tls13_read(client, (uintptr_t)&byte, 1) == BHASH_TLS13_CLOSED);
    }
    assert(bhash_tls13_shutdown(client) == 1);
    int64_t queued = bhash_bio_pending(output);
    assert(queued > 0 && bhash_tls13_shutdown(client) == 1 && bhash_bio_pending(output) == queued);
    assert(bhash_tls13_write(client, (uintptr_t)&byte, 1) == BHASH_TLS13_CLOSED);
    drain_client(output, SSL_get_rbio(server));
    if (server_closes_first) {
        assert(SSL_shutdown(server) == 1);
    } else {
        size_t read = 0;
        assert(SSL_read_ex(server, &byte, 1, &read) == 0);
        assert(SSL_get_error(server, 0) == SSL_ERROR_ZERO_RETURN);
        assert(SSL_shutdown(server) == 1);
        feed_server(server_out, input);
        assert(bhash_tls13_read(client, (uintptr_t)&byte, 1) == BHASH_TLS13_CLOSED);
    }
    assert(bhash_tls13_read(client, (uintptr_t)&byte, 1) == BHASH_TLS13_CLOSED);
}

static void reject_application_record(bhash_tls13 client, bhash_bio input, bhash_bio output,
                                      SSL *server)
{
    const unsigned char bytes[] = {7, 0, 99};
    unsigned char wire[128], plain = 0xa5;
    server_write(server, bytes, sizeof(bytes));
    int length = BIO_read(SSL_get_wbio(server), wire, sizeof(wire));
    assert(length > 5 && BIO_ctrl_pending(SSL_get_wbio(server)) == 0);
    wire[length - 1] ^= 1;
    assert(bhash_bio_write(input, (uintptr_t)wire, length - 1) == length - 1);
    assert(bhash_tls13_read(client, (uintptr_t)&plain, 1) == 0 && plain == 0xa5);
    assert(bhash_bio_write(input, (uintptr_t)(wire + length - 1), 1) == 1);
    assert(bhash_tls13_read(client, (uintptr_t)&plain, 1) == BHASH_TLS13_ERROR && plain == 0xa5);
    assert(bhash_tls13_read(client, (uintptr_t)&plain, 1) == BHASH_TLS13_ERROR);
    assert(bhash_tls13_write(client, (uintptr_t)bytes, sizeof(bytes)) == BHASH_TLS13_ERROR);
    assert(bhash_bio_pending(output) > 0);
    drain_client(output, SSL_get_rbio(server));
    size_t read = 0;
    assert(SSL_read_ex(server, &plain, 1, &read) == 0);
    assert(SSL_get_error(server, 0) == SSL_ERROR_SSL);
    assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_SSLV3_ALERT_BAD_RECORD_MAC);
    ERR_clear_error();
}

static int split_handshake_record(unsigned char *flight, int size, int capacity)
{
    assert(capacity - size >= 5 && size > 5 && flight[0] == 22);
    int length = (flight[3] << 8) | flight[4];
    assert(length > 3 && length <= size - 5);
    /* The first TLS record ends midway through the handshake message header. */
    const int first = 3;
    unsigned char *second = flight + 5 + first;
    memmove(second + 5, second, (size_t)(size - 5 - first));
    memcpy(second, flight, 3);
    second[3] = (unsigned char)((length - first) >> 8);
    second[4] = (unsigned char)(length - first);
    flight[3] = 0;
    flight[4] = first;
    return size + 5;
}

static void client_retry_round(SSL *server, bhash_tls13 client, bhash_bio input,
                               bhash_bio output, int split, int repeat, size_t early_tail)
{
    unsigned char wire[4096];
    BIO *server_out = SSL_get_wbio(server);
    int length = BIO_read(server_out, wire, sizeof(wire));
    assert(length >= 61 && BIO_ctrl_pending(server_out) == 0);
    assert(wire[0] == 22 && wire[5] == SSL3_MT_SERVER_HELLO);
    assert(wire[11] == 0xcf && wire[12] == 0x21 && wire[13] == 0xad && wire[14] == 0x74);
    if (split)
        length = split_handshake_record(wire, length, sizeof(wire));
    for (int pos = 0; pos < length; ) {
        int count = length - pos;
        if (count > 17)
            count = 17;
        assert(bhash_bio_write(input, (uintptr_t)(wire + pos), count) == count);
        assert(bhash_tls13_step(client) == 0);
        pos += count;
    }
    unsigned char hello[16389];
    int64_t hello_size = bhash_bio_read(output, (uintptr_t)hello, sizeof(hello));
    assert(hello_size > (int64_t)(early_tail + 47) && bhash_bio_pending(output) == 0);
    assert(hello[early_tail] == 22 && hello[early_tail + 1] == 3 && hello[early_tail + 2] == 3 &&
           hello[early_tail + 5] == SSL3_MT_CLIENT_HELLO);
    if (repeat) {
        unsigned char alert[7];
        assert(bhash_bio_write(input, (uintptr_t)wire, length) == length);
        assert(bhash_tls13_step(client) == BHASH_TLS13_ERROR);
        assert(bhash_bio_read(output, (uintptr_t)alert, sizeof(alert)) == sizeof(alert));
        assert(alert[0] == 21 && alert[5] == 2 && alert[6] == SSL_AD_UNEXPECTED_MESSAGE);
        assert(bhash_bio_pending(output) == 0);
    } else {
        assert(BIO_write(SSL_get_rbio(server), hello, (int)hello_size) == hello_size);
    }
}

static const unsigned char client_protocols[] = "\x08http/1.1\x02h2";
static const unsigned char server_protocols[] = "\x02h2\x08http/1.1";

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *length,
                       const unsigned char *offered, unsigned int size, void *arg)
{
    (void)ssl;
    (void)arg;
    // Full handshakes offer both names. Resumptions offer only the selected h2.
    assert((size == sizeof(client_protocols) - 1 && !memcmp(offered, client_protocols, size)) ||
           (size == 3 && !memcmp(offered, "\x02h2", 3)));
    *out = offered + size - 2;
    *length = 2;
    return SSL_TLSEXT_ERR_OK;
}

static void check_alpn(bhash_tls13 connection, SSL *peer, int expected)
{
    unsigned char bytes[2] = {0};
    const unsigned char *selected;
    unsigned length;
    SSL_get0_alpn_selected(peer, &selected, &length);
    assert(bhash_tls13_get_alpn(connection, 0, 0) == (expected ? 2 : 0));
    assert(length == (expected ? 2u : 0u));
    if (expected) {
        assert(!memcmp(selected, "h2", 2));
        assert(bhash_tls13_get_alpn(connection, (uintptr_t)bytes, 1) == -1 && bytes[0] == 0);
        assert(bhash_tls13_get_alpn(connection, (uintptr_t)bytes, sizeof(bytes)) == 2);
        assert(!memcmp(bytes, "h2", 2));
    }
}

static void handshake(size_t identity_length, size_t fragment, enum check check,
                      int middlebox_compat, int split_records)
{
    struct credentials credential = {.identity_length = identity_length};
    random_bytes(credential.psk, sizeof(credential.psk));
    random_bytes(credential.identity, identity_length);
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    assert(context != NULL);
    assert(SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(context, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(context, "X25519"));
    const int ticket_expected = check == GOOD && identity_length == 128;
    assert(SSL_CTX_set_num_tickets(context, ticket_expected ? 1 : 0));
    SSL_CTX_clear_options(context, SSL_OP_ALLOW_NO_DHE_KEX);
    if (!middlebox_compat)
        SSL_CTX_clear_options(context, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_psk_find_session_callback(context, find_psk);
    if (check == CLIENT_GROUP_RETRY)
        SSL_CTX_set_alpn_select_cb(context, select_alpn, NULL);

    BIO *server_in = BIO_new(BIO_s_mem());
    BIO *server_out = BIO_new(BIO_s_mem());
    SSL *server = SSL_new(context);
    assert(server_in && server_out && server);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    assert(SSL_set_app_data(server, &credential));

    bhash_bio client_in = bhash_bio_new();
    bhash_bio client_out = bhash_bio_new();
    assert(client_in && client_out);
    unsigned char entropy[64], client_psk[32];
    random_bytes(entropy, sizeof(entropy));
    memcpy(client_psk, credential.psk, sizeof(client_psk));
    if (check == WRONG_PSK)
        client_psk[0] ^= 1;
    int retry = check == CLIENT_GROUP_RETRY || check == CLIENT_REPEATED_RETRY;
    int alpn = check == CLIENT_GROUP_RETRY;
    bhash_tls13 client = bhash_tls13_new_alpn((uintptr_t)client_psk, (uintptr_t)credential.identity,
        identity_length, (uintptr_t)entropy, client_in, client_out,
        retry ? BHASH_TLS13_CLIENT_DEFER_KEY_SHARE : 0,
        alpn ? (uintptr_t)client_protocols : 0, alpn ? sizeof(client_protocols) - 1 : 0);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    OPENSSL_cleanse(client_psk, sizeof(client_psk));
    assert(client != 0);
    assert(bhash_tls13_step(client) == 0);
    drain_client(client_out, server_in);
    int progress = SSL_do_handshake(server);
    int error = SSL_get_error(server, progress);
    assert(credential.identity_seen);
    if (retry) {
        assert(progress == -1 && error == SSL_ERROR_WANT_READ);
        client_retry_round(server, client, client_in, client_out, split_records,
                           check == CLIENT_REPEATED_RETRY, 0);
        if (check == CLIENT_GROUP_RETRY) {
            progress = SSL_do_handshake(server);
            error = SSL_get_error(server, progress);
        }
    }

    bhash_tls13_session session = 0;
    if (check == CLIENT_REPEATED_RETRY) {
        assert(bhash_tls13_step(client) == BHASH_TLS13_ERROR);
    } else if (check == WRONG_PSK) {
        assert(progress <= 0 && error == SSL_ERROR_SSL);
        assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_BINDER_DOES_NOT_VERIFY);
        ERR_clear_error();
    } else {
        if (progress != -1 || error != SSL_ERROR_WANT_READ)
            ERR_print_errors_fp(stderr);
        assert(progress == -1 && error == SSL_ERROR_WANT_READ);
        unsigned char flight[4096];
        int available = BIO_read(server_out, flight, sizeof(flight));
        assert(available > 0 && BIO_ctrl_pending(server_out) == 0);
        if (split_records)
            available = split_handshake_record(flight, available, sizeof(flight));
        if (check == ALTERED_SERVER_FLIGHT)
            flight[available - 1] ^= 1;
        int64_t status = 0;
        for (size_t pos = 0; pos < (size_t)available;) {
            size_t count = (size_t)available - pos;
            if (count > fragment)
                count = fragment;
            assert(bhash_bio_write(client_in, (uintptr_t)(flight + pos), count) == (int64_t)count);
            pos += count;
            status = bhash_tls13_step(client);
            if (pos < (size_t)available)
                assert(status == 0);
        }

        if (check == ALTERED_SERVER_FLIGHT) {
            assert(status == -1 && bhash_tls13_step(client) == -1);
            assert(bhash_bio_pending(client_out) == 0);
        } else {
            assert(status == 1 && bhash_tls13_step(client) == 1);
            const unsigned char first_data[] = {0, 42, 0};
            const int pipeline_data = check == GOOD && middlebox_compat;
            if (pipeline_data)
                assert(bhash_tls13_write(client, (uintptr_t)first_data, sizeof(first_data)) ==
                       sizeof(first_data));
            drain_client(client_out, server_in);
            progress = SSL_do_handshake(server);
            if (progress != 1)
                ERR_print_errors_fp(stderr);
            assert(progress == 1 && SSL_is_init_finished(server));
            check_alpn(client, server, alpn);
            assert(SSL_version(server) == TLS1_3_VERSION && SSL_session_reused(server));
            assert(SSL_get_negotiated_group(server) == NID_X25519);
            assert(strcmp(SSL_get_cipher_name(server), "TLS_CHACHA20_POLY1305_SHA256") == 0);
            if (pipeline_data) {
                unsigned char plain[sizeof(first_data)];
                size_t read = 0;
                assert(SSL_read_ex(server, plain, sizeof(plain), &read) == 1);
                assert(read == sizeof(first_data) && memcmp(plain, first_data, read) == 0);
            }
            if (check == ALTERED_APPLICATION_RECORD)
                reject_application_record(client, client_in, client_out, server);
            else
                exchange_application_data(client, client_in, client_out, server, middlebox_compat);
            if (ticket_expected) {
                session = bhash_tls13_take_session(client);
                assert(session && bhash_tls13_take_session(client) == 0);
            }
        }
    }
    OPENSSL_cleanse(credential.psk, sizeof(credential.psk));
    bhash_tls13_free(client);
    bhash_bio_free(client_in);
    bhash_bio_free(client_out);
    SSL_free(server);
    if (session) {
        bhash_tls13_session replacement = resume_confirmed(context, session);
        bhash_tls13_session_free(replacement);
        bhash_tls13_session_free(session);
    }
    SSL_CTX_free(context);
}

static int64_t retry_server_flight(SSL *client, bhash_tls13 server, bhash_bio input,
                                   bhash_bio output, int change_random)
{
    unsigned char wire[4096];
    int64_t retry_size = bhash_bio_read(output, (uintptr_t)wire, sizeof(wire));
    assert(retry_size >= 61 && bhash_bio_pending(output) == 0);
    assert(wire[0] == 22 && wire[5] == SSL3_MT_SERVER_HELLO);
    assert(wire[11] == 0xcf && wire[12] == 0x21 && wire[13] == 0xad && wire[14] == 0x74);
    size_t session_id_length = wire[43];
    size_t record_length = (size_t)((wire[3] << 8) | wire[4]) + 5;
    assert(record_length == 61 + session_id_length);
    assert((size_t)retry_size == record_length + (session_id_length ? 6 : 0));
    if (session_id_length)
        assert(wire[record_length] == 20 && wire[record_length + 5] == 1);
    assert(BIO_write(SSL_get_rbio(client), wire, (int)retry_size) == retry_size);

    int result = SSL_do_handshake(client);
    if (result != -1 || SSL_get_error(client, result) != SSL_ERROR_WANT_READ)
        ERR_print_errors_fp(stderr);
    assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    BIO *client_out = SSL_get_wbio(client);
    int length = BIO_read(client_out, wire, sizeof(wire));
    assert(length > 11 && BIO_ctrl_pending(client_out) == 0);
    if (change_random) {
        size_t start = wire[0] == 20 ? 6 : 0;
        assert((size_t)length > start + 11 && wire[start] == 22 &&
               wire[start + 5] == SSL3_MT_CLIENT_HELLO);
        wire[start + 11] ^= 1;
    }
    int64_t status = 0;
    for (int pos = 0; pos < length; ) {
        int count = length - pos;
        if (count > 37)
            count = 37;
        assert(bhash_bio_write(input, (uintptr_t)(wire + pos), count) == count);
        pos += count;
        status = bhash_tls13_step(server);
        if (pos < length)
            assert(status == 0 && bhash_bio_pending(output) == 0);
    }
    return status;
}

enum server_check { SERVER_OK, SERVER_BAD_IDENTITY, SERVER_BAD_PSK,
                    SERVER_NO_X25519, SERVER_BAD_FINISHED, SERVER_RETRY,
                    SERVER_RETRY_CHANGED_HELLO, SERVER_RETRY_BAD_PSK };

static void server_handshake(enum server_check check, size_t identity_length, int compat)
{
    struct credentials local = {.identity_length = identity_length};
    random_bytes(local.psk, sizeof(local.psk));
    random_bytes(local.identity, identity_length);
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server = bhash_tls13_server_new((uintptr_t)local.psk, (uintptr_t)local.identity,
        identity_length, (uintptr_t)entropy, input, output);
    if (check == SERVER_RETRY)
        assert(bhash_tls13_server_set_alpn(server, (uintptr_t)server_protocols, sizeof(server_protocols) - 1));
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(server && bhash_tls13_step(server) == 0 && bhash_bio_pending(output) == 0);
    unsigned char byte = 0;
    assert(bhash_tls13_write(server, (uintptr_t)&byte, 1) == BHASH_TLS13_ERROR);

    if (check == SERVER_BAD_PSK || check == SERVER_RETRY_BAD_PSK)
        local.psk[0] ^= 1;
    if (check == SERVER_BAD_IDENTITY)
        local.identity[0] ^= 1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    int retry = check == SERVER_RETRY || check == SERVER_RETRY_CHANGED_HELLO || check == SERVER_RETRY_BAD_PSK;
    assert(SSL_CTX_set1_groups_list(ctx, check == SERVER_NO_X25519 ? "P-256" :
                                   retry ? "*P-256:X25519" : "X25519"));
    SSL_CTX_clear_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
    if (!compat)
        SSL_CTX_clear_options(ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    SSL_CTX_set_psk_use_session_callback(ctx, use_psk);
    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem());
    BIO *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out && SSL_set_app_data(client, &local));
    assert(SSL_set_tlsext_host_name(client, "psk.example.test"));
    if (check == SERVER_RETRY)
        assert(SSL_set_alpn_protos(client, client_protocols, sizeof(client_protocols) - 1) == 0);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    int progress = SSL_do_handshake(client);
    assert(progress == -1 && SSL_get_error(client, progress) == SSL_ERROR_WANT_READ);
    assert(local.identity_seen);

    unsigned char bytes[4096];
    int length = BIO_read(client_out, bytes, sizeof(bytes));
    assert(length > 0 && BIO_ctrl_pending(client_out) == 0);
    if (compat)
        length = split_handshake_record(bytes, length, sizeof(bytes));
    int64_t status = 0;
    for (int i = 0; i < length; i++) {
        assert(bhash_bio_write(input, (uintptr_t)(bytes + i), 1) == 1);
        status = bhash_tls13_step(server);
        if (i < length - 1)
            assert(status == 0 && bhash_bio_pending(output) == 0);
    }

    if (retry) {
        assert(status == 0);
        status = retry_server_flight(client, server, input, output, check == SERVER_RETRY_CHANGED_HELLO);
    }
    if (check == SERVER_BAD_PSK || check == SERVER_BAD_IDENTITY || check == SERVER_NO_X25519 ||
        check == SERVER_RETRY_CHANGED_HELLO || check == SERVER_RETRY_BAD_PSK) {
        assert(status == BHASH_TLS13_ERROR && bhash_tls13_step(server) == BHASH_TLS13_ERROR);
        assert(bhash_bio_pending(output) == 7); /* A plaintext alert, without ServerHello. */
        drain_client(output, client_in);
        progress = SSL_do_handshake(client);
        assert(progress <= 0 && SSL_get_error(client, progress) == SSL_ERROR_SSL);
        int reason = ERR_GET_REASON(ERR_peek_last_error());
        if (check == SERVER_BAD_PSK || check == SERVER_RETRY_BAD_PSK)
            assert(reason == SSL_R_TLSV1_ALERT_DECRYPT_ERROR);
        else if (check == SERVER_BAD_IDENTITY)
            assert(reason == SSL_R_TLSV1_ALERT_UNKNOWN_PSK_IDENTITY);
        else if (check == SERVER_RETRY_CHANGED_HELLO)
            assert(reason == SSL_R_SSLV3_ALERT_ILLEGAL_PARAMETER);
        else
            assert(reason == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE);
        ERR_clear_error();
    } else {
        assert(status == 0 && bhash_bio_pending(output) > 0);
        assert(bhash_tls13_read(server, (uintptr_t)&byte, 1) == BHASH_TLS13_ERROR);
        drain_client(output, client_in);
        progress = SSL_do_handshake(client);
        if (progress != 1)
            ERR_print_errors_fp(stderr);
        assert(progress == 1 && SSL_is_init_finished(client) && SSL_session_reused(client));
        assert(SSL_version(client) == TLS1_3_VERSION && SSL_get_negotiated_group(client) == NID_X25519);
        assert(strcmp(SSL_get_cipher_name(client), "TLS_CHACHA20_POLY1305_SHA256") == 0);
        length = BIO_read(client_out, bytes, sizeof(bytes));
        assert(length > 5 && BIO_ctrl_pending(client_out) == 0);
        if (check == SERVER_BAD_FINISHED)
            bytes[length - 1] ^= 1;
        assert(bhash_bio_write(input, (uintptr_t)bytes, length - 1) == length - 1);
        assert(bhash_tls13_step(server) == 0);
        assert(bhash_bio_write(input, (uintptr_t)(bytes + length - 1), 1) == 1);
        status = bhash_tls13_step(server);
        if (check == SERVER_BAD_FINISHED) {
            assert(status == BHASH_TLS13_ERROR && bhash_tls13_step(server) == BHASH_TLS13_ERROR);
            drain_client(output, client_in);
            size_t read = 0;
            assert(SSL_read_ex(client, &byte, 1, &read) == 0);
            assert(SSL_get_error(client, 0) == SSL_ERROR_SSL);
            assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_SSLV3_ALERT_BAD_RECORD_MAC);
            ERR_clear_error();
        } else {
            assert(status == 1 && bhash_tls13_step(server) == 1);
            check_alpn(server, client, check == SERVER_RETRY);
            assert(bhash_tls13_take_session(server) == 0);
            exchange_application_data(server, input, output, client, compat);
        }
    }

    OPENSSL_cleanse(local.psk, sizeof(local.psk));
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(client);
    SSL_CTX_free(ctx);
}

static EVP_PKEY *rsa_key(int bits)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    assert(ctx && EVP_PKEY_keygen_init(ctx) == 1);
    assert(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) == 1);
    assert(EVP_PKEY_generate(ctx, &key) == 1);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void add_extension(X509 *cert, X509 *issuer, int id, const char *value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, id, value);
    assert(ext && X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
}

static void add_unknown_critical_extension(X509 *cert, EVP_PKEY *signer)
{
    const unsigned char null_der[] = {0x05, 0};
    ASN1_OBJECT *oid = OBJ_txt2obj("1.3.6.1.4.1.55555.1", 1);
    ASN1_OCTET_STRING *contents = ASN1_OCTET_STRING_new();
    assert(oid && contents && ASN1_OCTET_STRING_set(contents, null_der, sizeof(null_der)));
    X509_EXTENSION *ext = X509_EXTENSION_create_by_OBJ(NULL, oid, 1, contents);
    assert(ext && X509_add_ext(cert, ext, -1) == 1);
    assert(X509_sign(cert, signer, EVP_sha256()) > 0);
    X509_EXTENSION_free(ext);
    ASN1_OCTET_STRING_free(contents);
    ASN1_OBJECT_free(oid);
}

static X509 *make_cert(EVP_PKEY *key, X509 *issuer, EVP_PKEY *signer, long serial,
                       time_t start, time_t end, const char *san, const char *eku)
{
    X509 *cert = X509_new();
    assert(cert && X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1);
    assert(ASN1_TIME_set(X509_getm_notBefore(cert), start));
    assert(ASN1_TIME_set(X509_getm_notAfter(cert), end));
    assert(X509_set_pubkey(cert, key) == 1);
    X509_NAME *subject = X509_get_subject_name(cert);
    const char *cn = issuer ? "server.example.test" : "Bhash test CA";
    assert(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                      (const unsigned char *)cn, -1, -1, 0) == 1);
    if (issuer == NULL) {
        assert(X509_set_issuer_name(cert, subject) == 1);
        add_extension(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
        add_extension(cert, cert, NID_key_usage, "critical,keyCertSign");
    } else {
        assert(X509_set_issuer_name(cert, X509_get_subject_name(issuer)) == 1);
        add_extension(cert, issuer, NID_basic_constraints, "critical,CA:FALSE");
        add_extension(cert, issuer, NID_key_usage, "critical,digitalSignature");
        if (san != NULL)
            add_extension(cert, issuer, NID_subject_alt_name, san);
        if (eku != NULL)
            add_extension(cert, issuer, NID_ext_key_usage, eku);
    }
    const EVP_MD *digest = EVP_PKEY_is_a(signer, "ED25519") ? NULL : EVP_sha256();
    assert(X509_sign(cert, signer, digest) > 0);
    return cert;
}

static int test_sni(SSL *ssl, int *alert, void *arg)
{
    (void)alert;
    const char *actual = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!arg) {
        assert(!actual);
        return SSL_TLSEXT_ERR_NOACK;
    }
    assert(actual && strcmp(actual, (const char *)arg) == 0);
    return SSL_TLSEXT_ERR_OK;
}

static int ip_literal(const char *name)
{
    return strchr(name, ':') != NULL || strspn(name, "0123456789.") == strlen(name);
}

static int reference_cert_result(X509 *anchor, X509 *leaf, const char *dns, time_t now)
{
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    assert(store && ctx && X509_STORE_add_cert(store, anchor) == 1);
    assert(X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1);
    assert(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER) == 1);
    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_time(param, now);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (ip_literal(dns))
        assert(X509_VERIFY_PARAM_set1_ip_asc(param, dns) == 1);
    else
        assert(X509_VERIFY_PARAM_set1_host(param, dns, 0) == 1);
    int result = X509_verify_cert(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return result;
}

static bhash_tls13_session resume_checked(SSL_CTX *ctx, bhash_tls13_session ticket,
                                          X509 *client_leaf, int options, const char *suite)
{
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem());
    BIO *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    unsigned char entropy[64];
    assert(input && output);
    random_bytes(entropy, sizeof(entropy));
    unsigned char fingerprint[32], observed[32];
    bhash_tls13 client;
    if (client_leaf) {
        unsigned length;
        assert(X509_digest(client_leaf, EVP_sha256(), fingerprint, &length) && length == sizeof(fingerprint));
        assert(bhash_tls13_session_client_cert_sha256(ticket, (uintptr_t)observed) == 1);
        assert(memcmp(fingerprint, observed, sizeof(fingerprint)) == 0);
        observed[31] ^= 1;
        assert(!bhash_tls13_resume_mtls(ticket, (uintptr_t)observed, (uintptr_t)entropy, input, output, 0));
        assert(!bhash_tls13_resume_mtls(ticket, 0, (uintptr_t)entropy, input, output, 0));
        assert(!bhash_tls13_resume_mtls(ticket, (uintptr_t)fingerprint, (uintptr_t)entropy,
                                      input, output, BHASH_TLS13_CLIENT_EARLY_DATA));
        assert(!bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output));
        assert(!bhash_tls13_resume_early(ticket, (uintptr_t)entropy, input, output));
        assert(!bhash_tls13_session_max_early_data(ticket) && !bhash_bio_pending(output));
        client = bhash_tls13_resume_mtls(ticket, (uintptr_t)fingerprint, (uintptr_t)entropy,
                                         input, output, options);
        assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
        assert(!bhash_tls13_session_client_cert_sha256(ticket, (uintptr_t)observed));
    } else {
        assert(!bhash_tls13_session_client_cert_sha256(ticket, (uintptr_t)observed));
        assert(!bhash_tls13_resume_mtls(ticket, (uintptr_t)observed, (uintptr_t)entropy, input, output, 0));
        client = bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output);
    }
    assert(client && bhash_tls13_take_session(client) == 0);
    assert(bhash_tls13_early_status(client) == BHASH_TLS13_EARLY_NOT_OFFERED);
    drain_client(output, server_in);
    assert(bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output) == 0);
    if (client_leaf)
        assert(!bhash_tls13_resume_mtls(ticket, (uintptr_t)fingerprint, (uintptr_t)entropy, input, output, 0));
    assert(bhash_bio_pending(output) == 0);
    OPENSSL_cleanse(entropy, sizeof(entropy));

    int progress = SSL_do_handshake(server);
    int error = SSL_get_error(server, progress);
    if (progress != -1 || error != SSL_ERROR_WANT_READ)
        ERR_print_errors_fp(stderr);
    assert(progress == -1 && error == SSL_ERROR_WANT_READ);
    feed_server(server_out, input);
    if (options == BHASH_TLS13_CLIENT_DEFER_KEY_SHARE) {
        assert(bhash_tls13_step(client) == 0);
        assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
        drain_client(output, server_in);
        progress = SSL_do_handshake(server);
        assert(progress == -1 && SSL_get_error(server, progress) == SSL_ERROR_WANT_READ);
        feed_server(server_out, input);
    }
    assert(bhash_tls13_step(client) == 1);
    assert(bhash_tls13_early_status(client) == BHASH_TLS13_EARLY_NOT_OFFERED);
    drain_client(output, server_in);
    progress = SSL_do_handshake(server);
    if (progress != 1)
        ERR_print_errors_fp(stderr);
    assert(progress == 1 && SSL_is_init_finished(server) && SSL_session_reused(server));
    if (client_leaf) {
        assert(SSL_get_verify_result(server) == X509_V_OK);
        X509 *peer = SSL_get0_peer_certificate(server);
        assert(peer && X509_cmp(peer, client_leaf) == 0);
        assert(bhash_tls13_client_cert_sha256(client, (uintptr_t)observed) == 1);
        assert(memcmp(fingerprint, observed, sizeof(fingerprint)) == 0);
    } else {
        assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
    }
    assert(SSL_get_negotiated_group(server) == NID_X25519);
    assert(strcmp(SSL_get_cipher_name(server), suite) == 0);
    check_alpn(client, server, bhash_tls13_get_alpn(client, 0, 0) > 0);
    assert(BIO_ctrl_pending(server_out) > 0);
    exchange_application_data(client, input, output, server, 1);
    bhash_tls13_session replacement = bhash_tls13_take_session(client);
    assert(replacement && bhash_tls13_take_session(client) == 0);
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    return replacement;
}

static bhash_tls13_session resume_confirmed(SSL_CTX *ctx, bhash_tls13_session ticket)
{
    return resume_checked(ctx, ticket, NULL, 0, "TLS_CHACHA20_POLY1305_SHA256");
}

enum { TEST_EARLY_LIMIT = 20000 };

struct early_policy_result {
    int accept;
    int called;
};

static int early_policy(SSL *ssl, void *argument)
{
    (void)ssl;
    struct early_policy_result *policy = argument;
    policy->called = 1;
    return policy->accept;
}

static bhash_tls13_session resume_early_confirmed(SSL_CTX *ctx,
                                                 bhash_tls13_session ticket,
                                                 int accept, int send_payload)
{
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem());
    BIO *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    assert((SSL_get_options(server) & SSL_OP_NO_ANTI_REPLAY) == 0);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    struct early_policy_result policy = {.accept = accept};
    SSL_set_allow_early_data_cb(server, early_policy, &policy);

    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    unsigned char entropy[64], data[TEST_EARLY_LIMIT + 1], plain[4093];
    assert(input && output);
    random_bytes(entropy, sizeof(entropy));
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (unsigned char)(i * 51 + i / 13);
    assert(bhash_tls13_session_max_early_data(ticket) == TEST_EARLY_LIMIT);
    bhash_tls13 client = bhash_tls13_resume_early(ticket, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(client && bhash_tls13_session_max_early_data(ticket) == 0);
    assert(bhash_tls13_early_status(client) == BHASH_TLS13_EARLY_PENDING);
    assert(bhash_tls13_write(client, (uintptr_t)data, sizeof(data)) == BHASH_TLS13_ERROR);
    if (send_payload) {
        assert(bhash_tls13_write_early(client, (uintptr_t)data, sizeof(data)) == 16384);
        assert(bhash_tls13_write_early(client, (uintptr_t)(data + 16384), sizeof(data) - 16384) ==
               TEST_EARLY_LIMIT - 16384);
        assert(bhash_tls13_write_early(client, (uintptr_t)data, 1) == 0);
    } else {
        assert(bhash_tls13_write_early(client, 0, 0) == 0);
    }
    drain_client(output, server_in);

    size_t offset = 0;
    int status;
    do {
        size_t read = 0;
        status = SSL_read_early_data(server, plain, sizeof(plain), &read);
        if (status == SSL_READ_EARLY_DATA_SUCCESS) {
            assert(accept && read > 0 && read <= TEST_EARLY_LIMIT - offset);
            assert(memcmp(data + offset, plain, read) == 0);
            offset += read;
        } else {
            assert(read == 0);
        }
    } while (status == SSL_READ_EARLY_DATA_SUCCESS);
    if (status == SSL_READ_EARLY_DATA_ERROR && SSL_get_error(server, 0) != SSL_ERROR_WANT_READ)
        ERR_print_errors_fp(stderr);
    assert(status == SSL_READ_EARLY_DATA_FINISH || SSL_get_error(server, 0) == SSL_ERROR_WANT_READ);
    assert(policy.called && offset == (accept && send_payload ? TEST_EARLY_LIMIT : 0));
    assert(BIO_read(server_out, plain, 1) == 1);
    assert(bhash_bio_write(input, (uintptr_t)plain, 1) == 1);
    assert(bhash_tls13_step(client) == 0);
    assert(bhash_tls13_early_status(client) == BHASH_TLS13_EARLY_PENDING);
    assert(bhash_tls13_write_early(client, (uintptr_t)data, 1) == BHASH_TLS13_ERROR);
    feed_server(server_out, input);
    assert(bhash_tls13_step(client) == 1);
    assert(bhash_tls13_early_status(client) ==
           (accept ? BHASH_TLS13_EARLY_ACCEPTED : BHASH_TLS13_EARLY_REJECTED));
    drain_client(output, server_in);

    if (status != SSL_READ_EARLY_DATA_FINISH) {
        size_t read = 0;
        status = SSL_read_early_data(server, plain, sizeof(plain), &read);
        if (status != SSL_READ_EARLY_DATA_FINISH)
            ERR_print_errors_fp(stderr);
        assert(status == SSL_READ_EARLY_DATA_FINISH && read == 0);
    }
    int progress = SSL_do_handshake(server);
    if (progress != 1)
        ERR_print_errors_fp(stderr);
    assert(progress == 1 && SSL_is_init_finished(server) && SSL_session_reused(server));
    assert(SSL_get_negotiated_group(server) == NID_X25519);
    assert(SSL_get_early_data_status(server) == (accept ? SSL_EARLY_DATA_ACCEPTED : SSL_EARLY_DATA_REJECTED));
    size_t read = 0;
    assert(SSL_read_ex(server, plain, sizeof(plain), &read) == 0 && read == 0);
    assert(SSL_get_error(server, 0) == SSL_ERROR_WANT_READ); /* No automatic retransmission. */
    exchange_application_data(client, input, output, server, accept);
    bhash_tls13_session replacement = bhash_tls13_take_session(client);
    assert(replacement);
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    return replacement;
}

static void reject_expired_session(bhash_tls13_session ticket, time_t elapsed)
{
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    unsigned char entropy[64];
    assert(input && output);
    random_bytes(entropy, sizeof(entropy));
    clock_offset = elapsed;
    assert(bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output) == 0);
    clock_offset = 0;
    assert(bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output) == 0);
    assert(bhash_bio_pending(output) == 0);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    bhash_bio_free(input);
    bhash_bio_free(output);
}

static int retry_cookie_generate(SSL *ssl, unsigned char *cookie, size_t *length)
{
    memcpy(cookie, SSL_get_app_data(ssl), 32);
    *length = 32;
    return 1;
}

static int retry_cookie_verify(SSL *ssl, const unsigned char *cookie, size_t length)
{
    return length == 32 && CRYPTO_memcmp(cookie, SSL_get_app_data(ssl), length) == 0;
}

static bhash_tls13_session client_resume_retry(SSL_CTX *ctx, bhash_tls13_session ticket, int early)
{
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem()), *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    unsigned char entropy[64], byte = 0x5a;
    assert(input && output);
    random_bytes(entropy, sizeof(entropy));
    int64_t options = BHASH_TLS13_CLIENT_DEFER_KEY_SHARE;
    if (early)
        options |= BHASH_TLS13_CLIENT_EARLY_DATA;
    bhash_tls13 client = bhash_tls13_resume_ex(ticket, (uintptr_t)entropy, input, output, options);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(client);
    if (early)
        assert(bhash_tls13_write_early(client, (uintptr_t)&byte, 1) == 1);
    drain_client(output, server_in);
    size_t read = 0;
    size_t early_tail = 0;
    int early_status = 0;
    if (early) {
        // Leave part of an early record in flight and append a wholly unsent
        // record, forcing the output BIO to compact the partial record.
        assert(bhash_tls13_write_early(client, (uintptr_t)&byte, 1) == 1);
        unsigned char prefix[7];
        assert(bhash_bio_read(output, (uintptr_t)prefix, sizeof(prefix)) == sizeof(prefix));
        assert(prefix[0] == 23 && BIO_write(server_in, prefix, sizeof(prefix)) == sizeof(prefix));
        early_tail = 5 + (size_t)((prefix[3] << 8) | prefix[4]) - sizeof(prefix);
        assert(bhash_tls13_write_early(client, (uintptr_t)&byte, 1) == 1);
        early_status = SSL_read_early_data(server, &byte, 1, &read);
        int retry_pending = early_status == SSL_READ_EARLY_DATA_ERROR &&
                            SSL_get_error(server, 0) == SSL_ERROR_WANT_READ;
        if (!retry_pending && early_status != SSL_READ_EARLY_DATA_FINISH)
            ERR_print_errors_fp(stderr);
        assert(read == 0 && (retry_pending || early_status == SSL_READ_EARLY_DATA_FINISH));
    } else {
        int result = SSL_do_handshake(server);
        assert(result == -1 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    }
    client_retry_round(server, client, input, output, 1, 0, early_tail);
    if (early)
        assert(bhash_tls13_write_early(client, (uintptr_t)&byte, 1) == BHASH_TLS13_ERROR);
    if (early && early_status != SSL_READ_EARLY_DATA_FINISH) {
        early_status = SSL_read_early_data(server, &byte, 1, &read);
        assert(read == 0 && (early_status == SSL_READ_EARLY_DATA_FINISH ||
               SSL_get_error(server, 0) == SSL_ERROR_WANT_READ));
    } else {
        int result = SSL_do_handshake(server);
        if (result != -1 || SSL_get_error(server, result) != SSL_ERROR_WANT_READ)
            ERR_print_errors_fp(stderr);
        assert(result == -1 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    }
    feed_server(server_out, input);
    assert(bhash_tls13_step(client) == 1);
    assert(bhash_tls13_early_status(client) ==
           (early ? BHASH_TLS13_EARLY_REJECTED : BHASH_TLS13_EARLY_NOT_OFFERED));
    drain_client(output, server_in);
    if (early && early_status != SSL_READ_EARLY_DATA_FINISH)
        assert(SSL_read_early_data(server, &byte, 1, &read) == SSL_READ_EARLY_DATA_FINISH && read == 0);
    assert(SSL_do_handshake(server) == 1 && SSL_session_reused(server));
    assert(SSL_get_negotiated_group(server) == NID_X25519);
    if (early)
        assert(SSL_get_early_data_status(server) == SSL_EARLY_DATA_REJECTED);
    exchange_application_data(client, input, output, server, 0);
    bhash_tls13_session replacement = bhash_tls13_take_session(client);
    assert(replacement);
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    return replacement;
}

static void client_certificate_retry(X509 *anchor, X509 *leaf, EVP_PKEY *key, time_t now,
                                     int use_cookie, int defer_share, const unsigned char *ip, size_t ip_size)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_use_certificate(ctx, leaf) == 1);
    assert(SSL_CTX_use_PrivateKey(ctx, key) == 1);
    assert(SSL_CTX_set_num_tickets(ctx, 1));
    assert(SSL_CTX_set_max_early_data(ctx, TEST_EARLY_LIMIT) == 1);
    // OpenSSL 3.5 removes a stateful anti-replay ticket while parsing the
    // first ClientHello, before deciding to retry. Use stateless tickets in
    // this fixture so the reference peer can verify the retry binder.
    SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
    const unsigned char context[] = "bhash-client-retry";
    assert(SSL_CTX_set_session_id_context(ctx, context, sizeof(context) - 1) == 1);
    if (use_cookie) {
        SSL_CTX_set_stateless_cookie_generate_cb(ctx, retry_cookie_generate);
        SSL_CTX_set_stateless_cookie_verify_cb(ctx, retry_cookie_verify);
    }
    unsigned char cookie[32], entropy[64], *der = NULL;
    random_bytes(cookie, sizeof(cookie));
    random_bytes(entropy, sizeof(entropy));
    int der_length = i2d_X509(anchor, &der);
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem()), *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out && der_length > 0);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    assert(SSL_set_app_data(server, cookie));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    const char *dns = "server.example.test";
    int options = defer_share ? BHASH_TLS13_CLIENT_DEFER_KEY_SHARE : 0;
    if (ip) {
        options |= BHASH_TLS13_CLIENT_BINARY_IP;
        SSL_CTX_set_tlsext_servername_callback(ctx, test_sni);
        assert(!bhash_tls13_new_x509_ex((uintptr_t)der, der_length, (uintptr_t)ip, 3,
            now, (uintptr_t)entropy, input, output, options));
        assert(!bhash_bio_pending(output));
    }
    bhash_tls13 client = bhash_tls13_new_x509_ex((uintptr_t)der, der_length,
        ip ? (uintptr_t)ip : (uintptr_t)dns, ip ? ip_size : strlen(dns),
        now, (uintptr_t)entropy, input, output, options);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    OPENSSL_free(der);
    assert(client);
    drain_client(output, server_in);
    if (use_cookie) {
        assert(SSL_stateless(server) == 0);
    } else {
        int result = SSL_do_handshake(server);
        assert(result == -1 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    }
    client_retry_round(server, client, input, output, 1, 0, 0);
    if (use_cookie)
        assert(SSL_stateless(server) == 1);
    int result = SSL_do_handshake(server);
    if (result != -1 || SSL_get_error(server, result) != SSL_ERROR_WANT_READ)
        ERR_print_errors_fp(stderr);
    assert(result == -1 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    feed_server(server_out, input);
    assert(bhash_tls13_step(client) == 1);
    drain_client(output, server_in);
    assert(SSL_do_handshake(server) == 1 && !SSL_session_reused(server));
    assert(SSL_get_negotiated_group(server) == NID_X25519);
    exchange_application_data(client, input, output, server, 1);
    bhash_tls13_session ticket = bhash_tls13_take_session(client);
    assert(ticket);
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    if (!use_cookie) {
        bhash_tls13_session replacement = client_resume_retry(ctx, ticket, 0);
        bhash_tls13_session renewed = client_resume_retry(ctx, replacement, 1);
        bhash_tls13_session_free(renewed);
        bhash_tls13_session_free(replacement);
    } else if (!defer_share) {
        bhash_tls13_session replacement = resume_confirmed(ctx, ticket);
        bhash_tls13_session_free(replacement);
    }
    bhash_tls13_session_free(ticket);
    SSL_CTX_free(ctx);
}

static void reject_unrecognized_session(bhash_tls13_session ticket, X509 *leaf, EVP_PKEY *key,
                                        const unsigned char *fingerprint)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    assert(SSL_CTX_use_certificate(ctx, leaf) == 1);
    assert(SSL_CTX_use_PrivateKey(ctx, key) == 1);
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem());
    BIO *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    unsigned char entropy[64];
    assert(input && output);
    random_bytes(entropy, sizeof(entropy));
    assert(bhash_tls13_session_max_early_data(ticket) == 0);
    assert(bhash_tls13_resume_early(ticket, (uintptr_t)entropy, input, output) == 0);
    bhash_tls13 client = fingerprint
        ? bhash_tls13_resume_mtls(ticket, (uintptr_t)fingerprint, (uintptr_t)entropy, input, output, 0)
        : bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(client);
    drain_client(output, server_in);
    int progress = SSL_do_handshake(server);
    assert(progress == -1 && SSL_get_error(server, progress) == SSL_ERROR_WANT_READ);
    assert(!SSL_session_reused(server)); /* The fresh context attempts a full handshake. */
    assert(BIO_ctrl_pending(server_out) > 0);
    feed_server(server_out, input);
    assert(bhash_tls13_step(client) == BHASH_TLS13_ERROR);
    unsigned char observed[32];
    assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
    assert(bhash_tls13_take_session(client) == 0 && bhash_bio_pending(output) == 0);
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    SSL_CTX_free(ctx);
}

struct server_status {
    const char *crl;
    const uintptr_t *ocsp;
    int count;
    int alert;
    int require_staple;
    bhash_tls13_ocsp_cache cache;
    const uintptr_t *staples;
    int staple_count;
};

static void set_server_status(bhash_tls13 client, const struct server_status *policy)
{
    const char *crl = policy->crl;
    if (crl) {
        assert(!bhash_tls13_client_set_server_crl_file(client, 0));
        assert(!bhash_tls13_client_set_server_crl_file(client, (uintptr_t)""));
        assert(!bhash_tls13_client_set_server_crl_file(client, (uintptr_t)"build/nonexistent.crl"));
        assert(bhash_tls13_client_set_server_crl_file(client, (uintptr_t)crl));
        assert(!bhash_tls13_client_set_server_crl_file(client, (uintptr_t)crl));
    }
    if (policy->ocsp) {
        const uintptr_t missing[] = {(uintptr_t)"build/nonexistent.der"};
        uintptr_t paths[32];
        memcpy(paths, policy->ocsp, policy->count * sizeof(*paths));
        assert(!bhash_tls13_client_set_server_ocsp_files(client, 0, 1));
        assert(!bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)paths, 0));
        assert(!bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)paths, 33));
        assert(!bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)missing, 1));
        assert(bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)paths, policy->count));
        assert(!bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)paths, policy->count));
        memset(paths, 0, sizeof(paths));
    }
}

static int staple_response(SSL *ssl, void *arg)
{
    const struct server_status *policy = arg;
    assert(SSL_get_tlsext_status_type(ssl) == TLSEXT_STATUSTYPE_ocsp);
    if (!policy->staple_count)
        return SSL_TLSEXT_ERR_NOACK;
    FILE *file = fopen((const char *)policy->staples[0], "rb");
    unsigned char *data = OPENSSL_malloc(16384);
    assert(file && data);
    size_t length = fread(data, 1, 16384, file);
    assert(length && length < 16384 && !fclose(file));
    assert(SSL_set_tlsext_status_ocsp_resp(ssl, data, length));
    return SSL_TLSEXT_ERR_OK;
}

static bhash_tls13_session chain_handshake(const char *description, X509 *anchor, X509 *leaf,
                                           EVP_PKEY *leaf_key, const char *dns, time_t now,
                                           X509 *intermediate, int send_anchor, int expected, size_t fragment,
                                           const struct server_status *policy)
{
    const int stapled = policy && policy->require_staple;
    if (anchor && !intermediate)
        assert(reference_cert_result(anchor, leaf, dns, now) == (stapled || expected));
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set_num_tickets(ctx, 2));
    if (send_anchor) {
        assert(SSL_CTX_set_max_early_data(ctx, TEST_EARLY_LIMIT) == 1);
        assert(SSL_CTX_set_recv_max_early_data(ctx, TEST_EARLY_LIMIT + 512) == 1);
        const unsigned char session_id_context[] = "bhash-early-data";
        assert(SSL_CTX_set_session_id_context(ctx, session_id_context,
                                              sizeof(session_id_context) - 1) == 1);
    }
    /* The byte-fragmented positive case uses a ticket that outlives its leaf. */
    const int check_certificate_expiry = expected && fragment == 1;
    SSL_CTX_set_timeout(ctx, check_certificate_expiry ? 7200 : 120);
    assert(SSL_CTX_use_certificate(ctx, leaf) == 1);
    assert(SSL_CTX_use_PrivateKey(ctx, leaf_key) == 1);
    if (intermediate)
        assert(SSL_CTX_add1_chain_cert(ctx, intermediate) == 1);
    if (send_anchor)
        assert(SSL_CTX_add1_chain_cert(ctx, anchor) == 1);
    SSL_CTX_set_tlsext_servername_callback(ctx, test_sni);
    SSL_CTX_set_tlsext_servername_arg(ctx, ip_literal(dns) ? NULL : (void *)dns);
    if (stapled) {
        SSL_CTX_set_tlsext_status_cb(ctx, staple_response);
        SSL_CTX_set_tlsext_status_arg(ctx, (void *)policy);
    }

    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem());
    BIO *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);

    unsigned char *der = NULL;
    int der_length = anchor ? i2d_X509(anchor, &der) : 0;
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    assert((!anchor || der_length > 0) && input && output);
    bhash_tls13 client = anchor
        ? bhash_tls13_new_x509_ex((uintptr_t)der, der_length, (uintptr_t)dns,
            strlen(dns), now, (uintptr_t)entropy, input, output,
            stapled ? BHASH_TLS13_CLIENT_REQUIRE_OCSP_STAPLE : 0)
        : bhash_tls13_new_x509_store(0, 0, (uintptr_t)dns, strlen(dns), now,
            (uintptr_t)entropy, input, output, 0);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    OPENSSL_free(der);
    assert(client);
    if (policy)
        set_server_status(client, policy);
    assert(bhash_tls13_step(client) == 0);
    assert(bhash_tls13_take_session(client) == 0);
    drain_client(output, server_in);
    int progress = SSL_do_handshake(server);
    int error = SSL_get_error(server, progress);
    if (progress != -1 || error != SSL_ERROR_WANT_READ)
        ERR_print_errors_fp(stderr);
    assert(progress == -1 && error == SSL_ERROR_WANT_READ);
    unsigned char flight[8192];
    int available = BIO_read(server_out, flight, sizeof(flight));
    assert(available > 0 && BIO_ctrl_pending(server_out) == 0);

    int64_t status = 0;
    for (size_t pos = 0; pos < (size_t)available && status == 0;) {
        size_t count = (size_t)available - pos;
        if (count > fragment)
            count = fragment;
        assert(bhash_bio_write(input, (uintptr_t)(flight + pos), count) == (int64_t)count);
        pos += count;
        status = bhash_tls13_step(client);
        if (expected && pos < (size_t)available && status != 0) {
            fprintf(stderr, "Unexpected handshake status %lld for %s (%s) at byte %zu\n",
                    (long long)status, description, dns, pos);
            assert(status == 0);
        }
    }

    if (status != (expected ? 1 : -1))
        fprintf(stderr, "Unexpected Bhash status %lld for %s\n", (long long)status, description);
    assert(status == (expected ? 1 : -1));
    assert(bhash_tls13_step(client) == status);
    bhash_tls13_session session = 0;
    if (expected) {
        drain_client(output, server_in);
        progress = SSL_do_handshake(server);
        if (progress != 1)
            ERR_print_errors_fp(stderr);
        assert(progress == 1 && SSL_is_init_finished(server));
        assert(SSL_version(server) == TLS1_3_VERSION && !SSL_session_reused(server));
        assert(SSL_get_negotiated_group(server) == NID_X25519);
        assert(strcmp(SSL_get_cipher_name(server), "TLS_CHACHA20_POLY1305_SHA256") == 0);
        assert(BIO_ctrl_pending(server_out) > 0); /* Encrypted NewSessionTicket records. */
        exchange_application_data(client, input, output, server, send_anchor);
        session = bhash_tls13_take_session(client);
        assert(session && bhash_tls13_take_session(client) == 0);
        if (stapled)
            assert(bhash_tls13_session_max_early_data(session) == TEST_EARLY_LIMIT);
    } else if (policy) {
        assert(!bhash_tls13_take_session(client));
        assert(bhash_bio_pending(output) > 0);
        drain_client(output, server_in);
        ERR_clear_error();
        assert(SSL_do_handshake(server) < 0);
        if (ERR_GET_REASON(ERR_peek_last_error()) != policy->alert)
            fprintf(stderr, "%s expected alert %d, received %d\n", description, policy->alert,
                    ERR_GET_REASON(ERR_peek_last_error()));
        assert(ERR_GET_REASON(ERR_peek_last_error()) == policy->alert);
        ERR_clear_error();
    } else {
        assert(bhash_bio_pending(output) == 0);
    }

    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    if (policy) {
        if (session) {
            bhash_tls13_session second = resume_confirmed(ctx, session);
            bhash_tls13_session third = resume_early_confirmed(ctx, second, 1, 1);
#ifdef BHASH_TEST_WRAP_SYSCALL
            if (stapled) {
                // Expiry after ClientHello must block the first early write as well.
                bhash_bio ci = bhash_bio_new(), co = bhash_bio_new();
                random_bytes(entropy, sizeof(entropy));
                bhash_tls13 pending = bhash_tls13_resume_early(third, (uintptr_t)entropy, ci, co);
                assert(pending && bhash_bio_pending(co));
                int64_t before = bhash_bio_pending(co);
                clock_offset = 61;
                assert(bhash_tls13_write_early(pending, (uintptr_t)"x", 1) == BHASH_TLS13_ERROR);
                assert(bhash_bio_pending(co) == before);
                clock_offset = 0;
                bhash_tls13_free(pending);
                bhash_bio_free(ci);
                bhash_bio_free(co);
            } else {
                reject_expired_session(third, 61);
            }
#endif
            bhash_tls13_session_free(third);
            bhash_tls13_session_free(second);
        }
        SSL_CTX_free(ctx);
        if (stapled) {
            bhash_tls13_session_free(session);
            return 0;
        }
        return session;
    }
    if (session && send_anchor) {
        bhash_tls13_session second = resume_confirmed(ctx, session);
        bhash_tls13_session third = resume_early_confirmed(ctx, second, 1, 1);
        bhash_tls13_session fourth = resume_early_confirmed(ctx, third, 0, 1);
        bhash_tls13_session fifth = resume_early_confirmed(ctx, fourth, 1, 0);
        reject_expired_session(fifth, 121);
        bhash_tls13_session_free(fifth);
        bhash_tls13_session_free(fourth);
        bhash_tls13_session_free(third);
        bhash_tls13_session_free(second);
    } else if (session && check_certificate_expiry) {
        reject_expired_session(session, intermediate ? 1801 : 3601);
    } else if (session) {
        reject_unrecognized_session(session, leaf, leaf_key, NULL);
    }
    bhash_tls13_session_free(session);
    SSL_CTX_free(ctx);
    return 0;
}

static void cert_chain_handshake(const char *description, X509 *anchor, X509 *leaf,
                                 EVP_PKEY *leaf_key, const char *dns, time_t now,
                                 X509 *intermediate, int send_anchor, int expected, size_t fragment)
{
    chain_handshake(description, anchor, leaf, leaf_key, dns, now, intermediate,
                    send_anchor, expected, fragment, NULL);
}

static void cert_handshake(const char *description, X509 *anchor, X509 *leaf,
                           EVP_PKEY *leaf_key, const char *dns, time_t now,
                           int send_anchor, int expected, size_t fragment)
{
    cert_chain_handshake(description, anchor, leaf, leaf_key, dns, now, NULL,
                         send_anchor, expected, fragment);
}

static void replace_extension(X509 *cert, X509 *issuer, int id, const char *value);

enum client_auth_case {
    AUTH_CHAIN, AUTH_RETRY, AUTH_LEAF_ONLY, AUTH_EMPTY, AUTH_OPTIONAL, AUTH_NO_REQUEST,
    AUTH_WRONG_CA, AUTH_UNSUPPORTED_SCHEME, AUTH_WRONG_HOST, AUTH_ALPN
};

static void client_auth_cipher(X509 *root, X509 *issuer, X509 *server_leaf, EVP_PKEY *server_key,
                                  X509 *client_leaf, EVP_PKEY *client_key, time_t now,
                                  enum client_auth_case mode, const char *suite)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, suite));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    const unsigned char session_scope[] = "bhash-client-mtls";
    assert(SSL_CTX_set_session_id_context(ctx, session_scope, sizeof(session_scope) - 1));
    assert(SSL_CTX_set_num_tickets(ctx, 2));
    if (mode == AUTH_ALPN)
        SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    SSL_CTX_set_timeout(ctx, 7200);
    assert(SSL_CTX_use_certificate(ctx, server_leaf) == 1);
    assert(SSL_CTX_use_PrivateKey(ctx, server_key) == 1);
    assert(SSL_CTX_add1_chain_cert(ctx, issuer) == 1);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), root) == 1);
    if (mode != AUTH_NO_REQUEST) {
        int verify = SSL_VERIFY_PEER;
        if (mode != AUTH_OPTIONAL && mode != AUTH_WRONG_CA && mode != AUTH_UNSUPPORTED_SCHEME)
            verify |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_CTX_set_verify(ctx, verify, NULL);
        X509 *hint = mode == AUTH_WRONG_CA ? server_leaf : root;
        if (mode == AUTH_LEAF_ONLY)
            hint = issuer;
        assert(SSL_CTX_add_client_CA(ctx, hint) == 1);
        if (mode == AUTH_UNSUPPORTED_SCHEME)
            assert(SSL_CTX_set1_client_sigalgs_list(ctx, "rsa_pss_rsae_sha384:rsa_pkcs1_sha256") == 1);
    }
    SSL *server = SSL_new(ctx);
    BIO *server_in = BIO_new(BIO_s_mem()), *server_out = BIO_new(BIO_s_mem());
    assert(server && server_in && server_out);
    SSL_set_bio(server, server_in, server_out);
    SSL_set_accept_state(server);

    unsigned char *anchor = NULL, *leaf = NULL, *intermediate = NULL, *key = NULL;
    int anchor_size = i2d_X509(root, &anchor);
    int leaf_size = i2d_X509(client_leaf, &leaf);
    int issuer_size = i2d_X509(issuer, &intermediate);
    int key_size;
    int ed = EVP_PKEY_is_a(client_key, "ED25519");
    if (mode == AUTH_RETRY && ed) {
        size_t size = 32;
        key = OPENSSL_malloc(size);
        assert(key && EVP_PKEY_get_raw_private_key(client_key, key, &size) == 1 && size == 32);
        key_size = (int)size;
    } else if (mode == AUTH_RETRY) {
        key_size = i2d_PrivateKey(client_key, &key);
    } else {
        PKCS8_PRIV_KEY_INFO *pkcs8 = EVP_PKEY2PKCS8(client_key);
        assert(pkcs8);
        key_size = i2d_PKCS8_PRIV_KEY_INFO(pkcs8, &key);
        PKCS8_PRIV_KEY_INFO_free(pkcs8);
    }
    assert(anchor_size > 0 && leaf_size > 0 && issuer_size > 0 && key_size > 0);
    const bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, leaf_size}, {(uintptr_t)intermediate, issuer_size}
    };
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    const char *dns = mode == AUTH_WRONG_HOST ? "wrong.example.test" : "server.example.test";
    int retry = mode == AUTH_RETRY || mode == AUTH_ALPN;
    int options = retry ? BHASH_TLS13_CLIENT_DEFER_KEY_SHARE : 0;
    bhash_tls13 client = bhash_tls13_new_x509_alpn((uintptr_t)anchor, anchor_size, (uintptr_t)dns,
        strlen(dns), now, (uintptr_t)entropy, input, output, options,
        mode == AUTH_ALPN ? (uintptr_t)client_protocols : 0, mode == AUTH_ALPN ? sizeof(client_protocols) - 1 : 0);
    assert(client);
    assert(bhash_tls13_get_alpn(client, 0, 0) == -1);
    unsigned char observed[32], fingerprint[32];
    unsigned length;
    assert(X509_digest(client_leaf, EVP_sha256(), fingerprint, &length) && length == sizeof(fingerprint));
    assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
    bhash_tls13_session ticket = 0;
    if (mode == AUTH_CHAIN) {
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 2, (uintptr_t)key, key_size - 1));
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 0, (uintptr_t)key, key_size));
        if (ed) {
            // Reject a different seed and a PKCS#8 key with an incorrect algorithm identifier.
            assert(key_size == 48);
            key[key_size - 1] ^= 1;
            assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 2, (uintptr_t)key, key_size));
            key[key_size - 1] ^= 1;
            key[11] ^= 1;
            assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 2, (uintptr_t)key, key_size));
            key[11] ^= 1;
        }
        unsigned char *wrong_key = NULL;
        int wrong_size = i2d_PrivateKey(server_key, &wrong_key);
        assert(wrong_size > 0);
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 2, (uintptr_t)wrong_key, wrong_size));
        const bhash_tls13_der_certificate reversed[] = {chain[1], chain[0]};
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)reversed, 2, (uintptr_t)key, key_size));
        unsigned char *server_der = NULL;
        int server_size = i2d_X509(server_leaf, &server_der);
        assert(server_size > 0);
        const bhash_tls13_der_certificate wrong_purpose = {(uintptr_t)server_der, server_size};
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)&wrong_purpose, 1,
                                                (uintptr_t)wrong_key, wrong_size));
        OPENSSL_clear_free(wrong_key, wrong_size);
        OPENSSL_free(server_der);
    }
    if (mode != AUTH_EMPTY && mode != AUTH_OPTIONAL) {
        int count = mode == AUTH_LEAF_ONLY ? 1 : 2;
        assert(bhash_tls13_client_set_certificate(client, (uintptr_t)chain, count, (uintptr_t)key, key_size));
        assert(!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, count, (uintptr_t)key, key_size));
    }
    // The library owns all the credential bytes before the first handshake step.
    OPENSSL_clear_free(key, key_size);
    OPENSSL_clear_free(leaf, leaf_size);
    OPENSSL_clear_free(intermediate, issuer_size);
    OPENSSL_free(anchor);
    assert(bhash_tls13_step(client) == 0);
    drain_client(output, server_in);
    int result = SSL_do_handshake(server);
    assert(result < 0 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    if (retry) {
        feed_server(server_out, input);
        assert(bhash_tls13_step(client) == 0 && bhash_bio_pending(output) > 0);
        drain_client(output, server_in);
        result = SSL_do_handshake(server);
        assert(result < 0 && SSL_get_error(server, result) == SSL_ERROR_WANT_READ);
    }
    // Fragment the server flight, including CertificateRequest, across memory BIO writes.
    int64_t step = 0;
    while (BIO_ctrl_pending(server_out)) {
        unsigned char fragment[17];
        int bytes = BIO_read(server_out, fragment, sizeof(fragment));
        assert(bytes > 0 && bhash_bio_write(input, (uintptr_t)fragment, bytes) == bytes);
        step = bhash_tls13_step(client);
        if (step < 0)
            break;
    }
    if (mode == AUTH_WRONG_HOST) {
        assert(step == -1 && bhash_bio_pending(output) == 0);
        assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
    } else {
        assert(step == 1);
        drain_client(output, server_in);
        result = SSL_do_handshake(server);
        if (mode == AUTH_EMPTY || mode == AUTH_LEAF_ONLY) {
            assert(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL);
            if (mode == AUTH_LEAF_ONLY)
                assert(SSL_get_verify_result(server) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
            else
                assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
            ERR_clear_error();
        } else {
            if (result != 1) {
                fprintf(stderr, "Client auth case %d: %s\n", mode,
                        X509_verify_cert_error_string(SSL_get_verify_result(server)));
                ERR_print_errors_fp(stderr);
            }
            assert(result == 1 && SSL_get_verify_result(server) == X509_V_OK);
            assert(!strcmp(SSL_get_cipher_name(server), suite));
            X509 *peer = SSL_get0_peer_certificate(server);
            check_alpn(client, server, mode == AUTH_ALPN);
            if (mode == AUTH_CHAIN || retry) {
                assert(peer && X509_cmp(peer, client_leaf) == 0);
                STACK_OF(X509) *sent = SSL_get_peer_cert_chain(server);
                assert(sk_X509_num(sent) == 1 && X509_cmp(sk_X509_value(sent, 0), issuer) == 0);
                assert(sk_X509_num(SSL_get0_verified_chain(server)) == 3);
                if (EVP_PKEY_is_a(client_key, "EC")) {
                    int signature, digest;
                    assert(SSL_get_peer_signature_type_nid(server, &signature) && signature == NID_X9_62_id_ecPublicKey);
                    assert(SSL_get_peer_signature_nid(server, &digest) && digest == NID_sha256);
                }
                assert(bhash_tls13_client_cert_sha256(client, (uintptr_t)observed) == 1);
                assert(memcmp(fingerprint, observed, sizeof(fingerprint)) == 0);
                exchange_application_data(client, input, output, server, 0);
                ticket = bhash_tls13_take_session(client);
                assert(ticket);
                assert(!bhash_tls13_take_session(client));
            } else {
                assert(!peer);
                assert(!bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
                feed_server(server_out, input);
                assert(bhash_tls13_read(client, (uintptr_t)observed, sizeof(observed)) == 0);
                ticket = bhash_tls13_take_session(client);
                assert(ticket && !bhash_tls13_session_client_cert_sha256(ticket, (uintptr_t)observed));
            }
        }
    }
    bhash_tls13_free(client);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(server);
    if (ticket && (mode == AUTH_CHAIN || mode == AUTH_ALPN)) {
        bhash_tls13_session replacement = resume_checked(ctx, ticket, client_leaf, 0, suite);
        bhash_tls13_session renewed = resume_checked(ctx, replacement, client_leaf,
                                                     BHASH_TLS13_CLIENT_DEFER_KEY_SHARE, suite);
        // Replacement tickets inherit the original client leaf's earlier deadline.
#ifdef BHASH_TEST_WRAP_SYSCALL
        clock_offset = 901;
        assert(!bhash_tls13_session_client_cert_sha256(renewed, (uintptr_t)observed));
        clock_offset = 0;
#endif
        reject_unrecognized_session(renewed, server_leaf, server_key, fingerprint);
        bhash_tls13_session_free(renewed);
        bhash_tls13_session_free(replacement);
    } else if (ticket && mode == AUTH_RETRY) {
        reject_unrecognized_session(ticket, server_leaf, server_key, fingerprint);
    }
    bhash_tls13_session_free(ticket);
    SSL_CTX_free(ctx);
}

static void client_auth_handshake(X509 *root, X509 *issuer, X509 *server_leaf, EVP_PKEY *server_key,
                                  X509 *client_leaf, EVP_PKEY *client_key, time_t now,
                                  enum client_auth_case mode)
{
    client_auth_cipher(root, issuer, server_leaf, server_key, client_leaf, client_key, now, mode, "TLS_CHACHA20_POLY1305_SHA256");
}


static void intermediate_checks(EVP_PKEY *root_key, EVP_PKEY *issuer_key, EVP_PKEY *leaf_key, time_t now)
{
    const char *dns = "server.example.test";
    X509 *root = make_cert(root_key, NULL, root_key, 20, now - 86400, now + 86400, NULL, NULL);
    X509 *issuer = make_cert(issuer_key, root, root_key, 21, now - 3600, now + 1800, NULL, NULL);
    assert(X509_NAME_add_entry_by_txt(X509_get_subject_name(issuer), "OU", MBSTRING_ASC,
                                     (const unsigned char *)"Intermediate", -1, -1, 0) == 1);
    replace_extension(issuer, root, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    replace_extension(issuer, root, NID_key_usage, "critical,keyCertSign");
    assert(X509_sign(issuer, root_key, EVP_sha256()) > 0);
    X509 *leaf = make_cert(leaf_key, issuer, issuer_key, 22, now - 3600, now + 3600,
                           "DNS:server.example.test", "serverAuth");
    cert_chain_handshake("root path length exceeded", root, leaf, leaf_key, dns, now, issuer, 0, 0, 17);
    replace_extension(root, root, NID_basic_constraints, "critical,CA:TRUE,pathlen:1");
    assert(X509_sign(root, root_key, EVP_sha256()) > 0);
    EVP_PKEY *client_key = rsa_key(2048);
    X509 *client_leaf = make_cert(client_key, issuer, issuer_key, 23, now - 3600, now + 900,
                                  NULL, "clientAuth");
    for (enum client_auth_case mode = AUTH_CHAIN; mode <= AUTH_WRONG_HOST; mode++)
        client_auth_handshake(root, issuer, leaf, leaf_key, client_leaf, client_key, now, mode);
    X509_free(client_leaf);
    EVP_PKEY_free(client_key);
    client_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    assert(client_key);
    client_leaf = make_cert(client_key, issuer, issuer_key, 68, now - 3600, now + 900, NULL, "clientAuth");
    for (enum client_auth_case mode = AUTH_CHAIN; mode <= AUTH_WRONG_HOST; mode++)
        client_auth_handshake(root, issuer, leaf, leaf_key, client_leaf, client_key, now, mode);
    X509_free(client_leaf);
    EVP_PKEY_free(client_key);
    puts("Bhash client Ed25519 mTLS with an intermediate, retry and resumption passed against OpenSSL");
    puts("Bhash client TLS 1.3 certificate chain and OpenSSL mutual authentication checks passed");
    puts("Bhash client mTLS resumption preserved the peer identity, replacement tickets and expiry");
    cert_chain_handshake("intermediate and ticket expiry", root, leaf, leaf_key, dns, now, issuer, 0, 1, 1);
    cert_chain_handshake("missing intermediate", root, leaf, leaf_key, dns, now, NULL, 0, 0, 17);
    cert_chain_handshake("wrong hostname through intermediate", root, leaf, leaf_key,
                         "wrong.example.test", now, issuer, 0, 0, 17);
    cert_chain_handshake("expired intermediate", root, leaf, leaf_key, dns, now + 1801, issuer, 0, 0, 17);
    cert_chain_handshake("untrusted chain", NULL, leaf, leaf_key, dns, now, issuer, 0, 0, 17);
#ifdef BHASH_TEST_WRAP_SYSCALL
    char fixture[] = "build/tls-ca.XXXXXX";
    int fd = mkstemp(fixture);
    assert(fd >= 0);
    FILE *bundle = fdopen(fd, "w");
    assert(bundle && PEM_write_X509(bundle, root) == 1 && fclose(bundle) == 0);
    system_ca_fixture = fixture;
    cert_chain_handshake("system CA bundle", NULL, leaf, leaf_key, dns, now, issuer, 0, 1, 17);
    system_ca_fixture = NULL;
    assert(unlink(fixture) == 0);
#endif
    X509_free(leaf);
    X509_free(issuer);
    X509_free(root);
}

static void san_checks(X509 *anchor, EVP_PKEY *ca_key, EVP_PKEY *server_key, time_t now)
{
    X509 *mixed = make_cert(server_key, anchor, ca_key, 12, now - 3600, now + 3600,
        "critical,DNS:*.Example.test,IP:127.0.0.1,IP:2001:db8::1,IP:2001:db8:abcd::", "serverAuth");
    X509 *dns_only = make_cert(server_key, anchor, ca_key, 13, now - 3600, now + 3600,
        "DNS:127.0.0.1,DNS:2001:db8::1,DNS:api*.example.test", "serverAuth");
    X509 *ip_only = make_cert(server_key, anchor, ca_key, 14, now - 3600, now + 3600,
        "IP:127.0.0.1", "serverAuth");
    const struct {
        X509 *leaf;
        const char *identity;
        int match;
    } cases[] = {
        {mixed, "API.example.TEST", 1},
        {mixed, "example.test", 0},
        {mixed, "deep.api.example.test", 0},
        {mixed, "api.other.test", 0},
        {dns_only, "api1.example.test", 0},
        {mixed, "127.0.0.1", 1},
        {mixed, "127.0.0.2", 0},
        {mixed, "2001:0DB8:0:0:0:0:0:1", 1},
        {mixed, "2001:db8:abcd::", 1},
        {mixed, "2001:db8::2", 0},
        {mixed, "::ffff:127.0.0.1", 0},
        {dns_only, "127.0.0.1", 0},
        {dns_only, "2001:db8::1", 0},
        {ip_only, "server.example.test", 0}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        cert_handshake("SAN identity", anchor, cases[i].leaf, server_key, cases[i].identity,
                       now, 0, cases[i].match, 17);
    const unsigned char ipv4[] = {127, 0, 0, 1};
    const unsigned char ipv6[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1};
    client_certificate_retry(anchor, mixed, server_key, now, 0, 1, ipv4, sizeof(ipv4));
    client_certificate_retry(anchor, mixed, server_key, now, 0, 1, ipv6, sizeof(ipv6));
    unsigned char *der = NULL, entropy[64];
    int length = i2d_X509(anchor, &der);
    assert(length > 0);
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    const char *invalid[] = {"*.example.test", "127.0.0.01", "256.0.0.1", "2001::db8::1",
                             "[::1]", "fe80::1%eth0", "host.example.test:443", "bad..example.test"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert(!bhash_tls13_new_x509((uintptr_t)der, length, (uintptr_t)invalid[i], strlen(invalid[i]),
            now, (uintptr_t)entropy, input, output));
        assert(!bhash_bio_pending(output));
    }
    bhash_bio_free(input);
    bhash_bio_free(output);
    OPENSSL_free(der);
    X509_free(ip_only);
    X509_free(dns_only);
    X509_free(mixed);
    puts("TLS wildcard DNS and IPv4/IPv6 SAN verification passed with OpenSSL, including retry and resumption");
}

static void certificate_checks(void)
{
    const char *dns = "server.example.test";
    const char *san = "DNS:server.example.test";
    time_t now = time(NULL);
    assert(now != (time_t)-1);
    EVP_PKEY *ca_key = rsa_key(3072);
    EVP_PKEY *other_key = rsa_key(2048);
    EVP_PKEY *server_key = rsa_key(2048);
    EVP_PKEY *wide_key = rsa_key(4096);
    X509 *anchor = make_cert(ca_key, NULL, ca_key, 1, now - 86400, now + 86400, NULL, NULL);
    X509 *other = make_cert(other_key, NULL, other_key, 2, now - 86400, now + 86400, NULL, NULL);
    X509 *leaf = make_cert(server_key, anchor, ca_key, 3, now - 3600, now + 3600, san, "serverAuth");
    const time_t generalized_end = 2682374400; /* 2055-01-01 UTC. */
    X509 *wide = make_cert(wide_key, anchor, ca_key, 4, now - 3600, generalized_end, san, "serverAuth");
    X509 *expired = make_cert(server_key, anchor, ca_key, 5, now - 3600, now - 1800, san, "serverAuth");
    X509 *missing_san = make_cert(server_key, anchor, ca_key, 6, now - 3600, now + 3600,
                                 NULL, "serverAuth");
    X509 *wrong_eku = make_cert(server_key, anchor, ca_key, 7, now - 3600, now + 3600,
                               san, "clientAuth");
    X509 *foreign = make_cert(server_key, other, other_key, 8, now - 3600, now + 3600,
                              san, "serverAuth");
    // An issuer with the same name and same RSA size still has a different key.
    EVP_PKEY *same_size_key = rsa_key(3072);
    X509 *same_size_ca = make_cert(same_size_key, NULL, same_size_key, 9,
                                   now - 86400, now + 86400, NULL, NULL);
    X509 *future = make_cert(server_key, anchor, ca_key, 10, now + 1800, now + 3600, san, "serverAuth");
    X509 *critical = make_cert(server_key, anchor, ca_key, 11, now - 3600, now + 3600, san, "serverAuth");
    add_unknown_critical_extension(critical, ca_key);

    cert_handshake("valid leaf", anchor, leaf, server_key, dns, now, 0, 1, 1);
    cert_handshake("large leaf and supplied anchor", anchor, wide, wide_key,
                   "SERVER.example.test", now, 1, 1, 17);
    cert_handshake("wrong DNS", anchor, leaf, server_key, "wrong.example.test", now, 0, 0, 17);
    cert_handshake("wrong CA signature", same_size_ca, leaf, server_key, dns, now, 0, 0, 8192);
    cert_handshake("expired leaf", anchor, expired, server_key, dns, now, 0, 0, 17);
    cert_handshake("not yet valid", anchor, future, server_key, dns, now, 0, 0, 17);
    cert_handshake("CN without SAN", anchor, missing_san, server_key, dns, now, 0, 0, 17);
    cert_handshake("clientAuth-only EKU", anchor, wrong_eku, server_key, dns, now, 0, 0, 17);
    cert_handshake("unsupported critical extension", anchor, critical, server_key, dns, now, 0, 0, 17);
    cert_handshake("second valid anchor", other, foreign, server_key, dns, now, 0, 1, 8192);
    client_certificate_retry(anchor, leaf, server_key, now, 0, 1, NULL, 0);
    client_certificate_retry(anchor, leaf, server_key, now, 1, 0, NULL, 0);
    client_certificate_retry(anchor, leaf, server_key, now, 1, 1, NULL, 0);
    san_checks(anchor, ca_key, server_key, now);
    intermediate_checks(ca_key, other_key, server_key, now);

    X509_free(anchor);
    X509_free(other);
    X509_free(leaf);
    X509_free(wide);
    X509_free(expired);
    X509_free(missing_san);
    X509_free(wrong_eku);
    X509_free(foreign);
    X509_free(same_size_ca);
    X509_free(future);
    X509_free(critical);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(other_key);
    EVP_PKEY_free(server_key);
    EVP_PKEY_free(wide_key);
    EVP_PKEY_free(same_size_key);
}

static void replace_extension(X509 *cert, X509 *issuer, int id, const char *value)
{
    const int index = X509_get_ext_by_NID(cert, id, -1);
    assert(index >= 0);
    X509_EXTENSION_free(X509_delete_ext(cert, index));
    add_extension(cert, issuer, id, value);
}

enum cookie_server_check { COOKIE_FRESH, COOKIE_WITH_GROUP, COOKIE_SAME_HANDLE,
                           COOKIE_BAD_TAG, COOKIE_WRONG_PEER, COOKIE_EXPIRED,
                           COOKIE_CHANGED_HELLO };

static bhash_tls13 stateless_server(const bhash_tls13_der_certificate *chain,
                                   const unsigned char seed[32], const unsigned char key[32],
                                   const unsigned char binding[32], bhash_bio input,
                                   bhash_bio output, bhash_tls13_server_sessions cache)
{
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)chain, 1, (uintptr_t)seed,
                                                      (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(server && bhash_tls13_server_enable_stateless_retry(server, (uintptr_t)key, (uintptr_t)binding) == 1);
    if (cache) {
        assert(bhash_tls13_server_enable_resumption(server, cache) == 1);
        assert(bhash_tls13_server_set_early_data(server, 4096) == 1);
    }
    return server;
}

static SSL_SESSION *stateless_server_cipher(X509 *leaf, X509 *anchor, const unsigned char seed[32],
                                               enum cookie_server_check check,
                                               bhash_tls13_server_sessions cache, SSL_SESSION *offered, const char *suite)
{
    unsigned char *der = NULL;
    int der_length = i2d_X509(leaf, &der);
    assert(der_length > 0);
    const bhash_tls13_der_certificate chain = {(uintptr_t)der, der_length};
    unsigned char key[32], binding[32];
    random_bytes(key, sizeof(key));
    random_bytes(binding, sizeof(binding));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server = stateless_server(&chain, seed, key, binding, input, output, cache);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, suite));
    assert(SSL_CTX_set1_groups_list(ctx, check == COOKIE_WITH_GROUP ? "*P-256:X25519" : "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), anchor) == 1);
    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    assert(SSL_set1_host(client, "server.example.test") == 1);
    assert(SSL_set_tlsext_host_name(client, "server.example.test"));
    int result;
    if (offered) {
        SSL_SESSION *copy = SSL_SESSION_dup(offered);
        assert(copy && SSL_SESSION_get_max_early_data(copy) == 4096 && SSL_set_session(client, copy) == 1);
        SSL_SESSION_free(copy);
        const unsigned char early[] = "early bytes before stateless retry";
        size_t written = 0;
        assert(SSL_write_early_data(client, early, sizeof(early), &written) == 1 && written == sizeof(early));
    } else {
        result = SSL_do_handshake(client);
        assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    }
    feed_server(client_out, input);
    assert(bhash_tls13_step(server) == BHASH_TLS13_RETRY_COOKIE);
    if (offered)
        assert(bhash_bio_pending(input) > 0);
    unsigned char hrr[256];
    int64_t hrr_size = bhash_bio_read(output, (uintptr_t)hrr, sizeof(hrr));
    assert(hrr_size >= 167 && bhash_bio_pending(output) == 0);
    assert(hrr[0] == 22 && hrr[5] == SSL3_MT_SERVER_HELLO && hrr[11] == 0xcf && hrr[12] == 0x21);
    size_t end = 5 + (size_t)((hrr[3] << 8) | hrr[4]);
    assert(end <= (size_t)hrr_size);
    const unsigned char *cookie = NULL;
    size_t cookie_length = 0;
    int retry_group = 0;
    for (size_t pos = 49 + hrr[43]; pos < end; ) {
        assert(end - pos >= 4);
        int type = (hrr[pos] << 8) | hrr[pos + 1];
        size_t length = (size_t)((hrr[pos + 2] << 8) | hrr[pos + 3]);
        assert(length <= end - pos - 4);
        if (type == 44) {
            assert(length > 2 && (size_t)((hrr[pos + 4] << 8) | hrr[pos + 5]) == length - 2);
            cookie = hrr + pos + 6;
            cookie_length = length - 2;
        } else if (type == 51) {
            assert(length == 2 && hrr[pos + 4] == 0 && hrr[pos + 5] == 29);
            retry_group = 1;
        }
        pos += 4 + length;
    }
    assert(cookie && cookie_length > 32 && retry_group == (check == COOKIE_WITH_GROUP));
    assert(BIO_write(client_in, hrr, (int)hrr_size) == hrr_size);

    if (check != COOKIE_SAME_HANDLE) {
        bhash_tls13_free(server);
        if (check == COOKIE_WRONG_PEER)
            binding[0] ^= 1;
        server = stateless_server(&chain, seed, key, binding, input, output, cache);
    }
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_free(der);

    result = SSL_do_handshake(client);
    assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    unsigned char wire[4096];
    int wire_size = BIO_read(client_out, wire, sizeof(wire));
    assert(wire_size > 0 && BIO_ctrl_pending(client_out) == 0);
    size_t pos = 0;
    assert((size_t)wire_size >= cookie_length);
    while (pos <= (size_t)wire_size - cookie_length && memcmp(wire + pos, cookie, cookie_length) != 0)
        pos++;
    assert(pos <= (size_t)wire_size - cookie_length);
    if (check == COOKIE_BAD_TAG)
        wire[pos + cookie_length - 1] ^= 1;
    if (check == COOKIE_CHANGED_HELLO) {
        size_t hello = wire[0] == 20 ? 6 : 0;
        assert((size_t)wire_size > hello + 11 && wire[hello] == 22 &&
               wire[hello + 5] == SSL3_MT_CLIENT_HELLO);
        wire[hello + 11] ^= 1;
    }
    if (check == COOKIE_EXPIRED)
        clock_offset = 61;
    int64_t status = 0;
    for (int offset = 0; offset < wire_size; ) {
        int length = wire_size - offset;
        if (length > 39)
            length = 39;
        assert(bhash_bio_write(input, (uintptr_t)(wire + offset), length) == length);
        offset += length;
        status = bhash_tls13_step(server);
        if (offset < wire_size)
            assert(status == 0 && bhash_bio_pending(output) == 0);
    }
    clock_offset = 0;
    SSL_SESSION *issued = NULL;
    if (check == COOKIE_BAD_TAG || check == COOKIE_WRONG_PEER || check == COOKIE_EXPIRED ||
        check == COOKIE_CHANGED_HELLO) {
        assert(status == BHASH_TLS13_ERROR && bhash_bio_pending(output) == 7);
        drain_client(output, client_in);
        result = SSL_do_handshake(client);
        assert(result <= 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
        assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_SSLV3_ALERT_ILLEGAL_PARAMETER);
        ERR_clear_error();
    } else {
        unsigned char byte = 0xa5;
        assert(status == 0 && bhash_tls13_read_early(server, (uintptr_t)&byte, 1) == 0 && byte == 0xa5);
        drain_client(output, client_in);
        result = SSL_do_handshake(client);
        if (result != 1)
            ERR_print_errors_fp(stderr);
        assert(result == 1 && SSL_session_reused(client) == (offered != NULL));
        assert(SSL_get_verify_result(client) == X509_V_OK && SSL_get_negotiated_group(client) == NID_X25519);
        if (offered)
            assert(SSL_get_early_data_status(client) == SSL_EARLY_DATA_REJECTED);
        feed_server(client_out, input);
        assert(bhash_tls13_step(server) == 1);
        if (offered)
            assert(bhash_tls13_early_status(server) == BHASH_TLS13_EARLY_REJECTED);
        if (cache) {
            drain_client(output, client_in);
            result = SSL_read(client, &byte, 1);
            assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
            issued = SSL_get1_session(client);
            assert(issued && SSL_SESSION_has_ticket(issued) && SSL_SESSION_is_resumable(issued));
        }
        assert(!strcmp(SSL_get_cipher_name(client), suite));
        // A fatal record error invalidates the ticket in the reference client.
        if (!cache && strcmp(suite, "TLS_CHACHA20_POLY1305_SHA256"))
            reject_application_record(server, input, output, client);
        else
            exchange_application_data(server, input, output, client, 1);
    }
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(client);
    SSL_CTX_free(ctx);
    return issued;
}

static SSL_SESSION *stateless_server_handshake(X509 *leaf, X509 *anchor, const unsigned char seed[32],
                                               enum cookie_server_check check,
                                               bhash_tls13_server_sessions cache, SSL_SESSION *offered)
{
    return stateless_server_cipher(leaf, anchor, seed, check, cache, offered, "TLS_CHACHA20_POLY1305_SHA256");
}

static void stateless_server_checks(X509 *leaf, X509 *anchor, const unsigned char seed[32])
{
    stateless_server_cipher(leaf, anchor, seed, COOKIE_WITH_GROUP, 0, NULL, "TLS_AES_128_GCM_SHA256");
    stateless_server_cipher(leaf, anchor, seed, COOKIE_WITH_GROUP, 0, NULL, "TLS_AES_256_GCM_SHA384");
    puts("AES-GCM stateless retry and invalid record tag rejection passed");
    stateless_server_handshake(leaf, anchor, seed, COOKIE_FRESH, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_WITH_GROUP, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_SAME_HANDLE, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_BAD_TAG, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_WRONG_PEER, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_EXPIRED, 0, NULL);
    stateless_server_handshake(leaf, anchor, seed, COOKIE_CHANGED_HELLO, 0, NULL);
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 180);
    assert(cache);
    SSL_SESSION *ticket = stateless_server_handshake(leaf, anchor, seed, COOKIE_FRESH, cache, NULL);
    SSL_SESSION *renewed = stateless_server_handshake(leaf, anchor, seed, COOKIE_WITH_GROUP, cache, ticket);
    SSL_SESSION_free(renewed);
    SSL_SESSION_free(ticket);
    const char *aes_suites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"};
    for (size_t i = 0; i < sizeof(aes_suites) / sizeof(aes_suites[0]); i++) {
        ticket = stateless_server_cipher(leaf, anchor, seed, COOKIE_FRESH, cache, NULL, aes_suites[i]);
        renewed = stateless_server_cipher(leaf, anchor, seed, COOKIE_WITH_GROUP, cache, ticket, aes_suites[i]);
        SSL_SESSION_free(renewed);
        SSL_SESSION_free(ticket);
        printf("%s session resumption and early-data rejection on stateless retry passed\n", aes_suites[i]);
    }
    bhash_tls13_server_sessions_free(cache);
}

enum x509_server_check { X509_SERVER_OK, X509_SERVER_WRONG_HOST,
                         X509_SERVER_UNTRUSTED, X509_SERVER_NO_SIGNATURE,
                         X509_SERVER_MISSING_ISSUER, X509_SERVER_RETRY, X509_SERVER_NO_CERT_SIGNATURE,
                         X509_SERVER_ALPN, X509_SERVER_ALPN_NO_MATCH, X509_SERVER_ALPN_NO_OFFER };

static void check_server_staple(SSL *client, const char *path)
{
    unsigned char *received = NULL;
    long size = SSL_get_tlsext_status_ocsp_resp(client, &received);
    if (!path) {
        assert(size <= 0);
        return;
    }
    FILE *file = fopen(path, "rb");
    unsigned char expected[16384];
    assert(file && size > 0 && (size_t)size == fread(expected, 1, sizeof(expected), file));
    assert(!fclose(file) && memcmp(received, expected, size) == 0);
}

static void x509_server_cipher(X509 *leaf, X509 *issuer, X509 *anchor,
                                  const unsigned char *key, int key_length, enum x509_server_check check,
                                  int compat, const char *response, const char *suite)
{
    unsigned char *leaf_der = NULL, *issuer_der = NULL;
    int leaf_len = i2d_X509(leaf, &leaf_der);
    int issuer_len = issuer != NULL ? i2d_X509(issuer, &issuer_der) : 0;
    assert(leaf_len > 0 && (issuer == NULL || issuer_len > 0));
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf_der, leaf_len},
        {(uintptr_t)issuer_der, issuer_len}
    };
    int chain_length = issuer == NULL || check == X509_SERVER_MISSING_ISSUER ? 1 : 2;
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server;
    if (key_length) {
        assert(!bhash_tls13_server_new_x509_rsa((uintptr_t)chain, chain_length, (uintptr_t)key,
            key_length - 1, (uintptr_t)entropy, input, output));
        assert(!bhash_tls13_server_new_x509_rsa((uintptr_t)chain, chain_length, (uintptr_t)key,
            0, (uintptr_t)entropy, input, output));
        assert(!bhash_tls13_server_new_x509_rsa((uintptr_t)chain, chain_length, (uintptr_t)key,
            8193, (uintptr_t)entropy, input, output));
        if (issuer) {
            bhash_tls13_der_certificate reversed[] = {chain[1], chain[0]};
            assert(!bhash_tls13_server_new_x509_rsa((uintptr_t)reversed, 2, (uintptr_t)key,
                key_length, (uintptr_t)entropy, input, output));
        }
        server = bhash_tls13_server_new_x509_rsa((uintptr_t)chain, chain_length,
            (uintptr_t)key, key_length, (uintptr_t)entropy, input, output);
    } else {
        unsigned char wrong_seed[32];
        memcpy(wrong_seed, key, sizeof(wrong_seed));
        wrong_seed[0] ^= 1;
        assert(!bhash_tls13_server_new_x509((uintptr_t)chain, chain_length, (uintptr_t)wrong_seed,
                                          (uintptr_t)entropy, input, output));
        OPENSSL_cleanse(wrong_seed, sizeof(wrong_seed));
        server = bhash_tls13_server_new_x509((uintptr_t)chain, chain_length,
            (uintptr_t)key, (uintptr_t)entropy, input, output);
    }
    assert(bhash_bio_pending(output) == 0);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    OPENSSL_free(leaf_der);
    OPENSSL_free(issuer_der);
    if (response) {
        const uintptr_t paths[] = {(uintptr_t)response};
        assert(!bhash_tls13_server_set_ocsp_files(server, 0, 1));
        assert(!bhash_tls13_server_set_ocsp_files(server, (uintptr_t)paths, 0));
        assert(bhash_tls13_server_set_ocsp_files(server, (uintptr_t)paths, 1));
        assert(!bhash_tls13_server_set_ocsp_files(server, (uintptr_t)paths, 1));
    }
    if (check >= X509_SERVER_ALPN) {
        assert(!bhash_tls13_server_set_alpn(server, (uintptr_t)"\x00", 1));
        assert(!bhash_tls13_server_set_alpn(server, (uintptr_t)"\x03h2", 3));
        assert(!bhash_tls13_server_set_alpn(server, (uintptr_t)server_protocols, 1025));
        assert(bhash_tls13_server_set_alpn(server, (uintptr_t)server_protocols, sizeof(server_protocols) - 1));
        assert(!bhash_tls13_server_set_alpn(server, (uintptr_t)server_protocols, sizeof(server_protocols) - 1));
    }
    assert(server && bhash_tls13_step(server) == 0);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, suite));
    int retry = check == X509_SERVER_RETRY || check == X509_SERVER_ALPN;
    assert(SSL_CTX_set1_groups_list(ctx, retry ? "*P-256:X25519" : "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), anchor) == 1);
    if (!compat)
        SSL_CTX_clear_options(ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
    const char *allowed = key_length ? "rsa_pss_rsae_sha256:rsa_pkcs1_sha256" : "ed25519:rsa_pkcs1_sha256";
    if (check == X509_SERVER_NO_SIGNATURE)
        allowed = key_length ? "ed25519:rsa_pkcs1_sha256" : "rsa_pss_rsae_sha256:rsa_pkcs1_sha256";
    else if (check == X509_SERVER_NO_CERT_SIGNATURE)
        allowed = "rsa_pss_rsae_sha256";
    if (!compat)
        assert(SSL_CTX_set1_sigalgs_list(ctx, allowed));

    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem());
    BIO *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    if (response && !compat)
        assert(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    const char *host = check == X509_SERVER_WRONG_HOST ? "wrong.example.test" : "server.example.test";
    assert(SSL_set1_host(client, host) == 1 && SSL_set_tlsext_host_name(client, host));
    if (check == X509_SERVER_ALPN)
        assert(SSL_set_alpn_protos(client, client_protocols, sizeof(client_protocols) - 1) == 0);
    if (check == X509_SERVER_ALPN_NO_MATCH)
        assert(SSL_set_alpn_protos(client, (const unsigned char *)"\x02h3", 3) == 0);

    int progress = SSL_do_handshake(client);
    assert(progress == -1 && SSL_get_error(client, progress) == SSL_ERROR_WANT_READ);
    unsigned char wire[4096];
    int length = BIO_read(client_out, wire, sizeof(wire));
    assert(length > 0 && BIO_ctrl_pending(client_out) == 0);
    if (compat)
        length = split_handshake_record(wire, length, sizeof(wire));
    assert(bhash_bio_write(input, (uintptr_t)wire, length) == length);
    int64_t status = bhash_tls13_step(server);
    if (retry) {
        assert(status == 0);
        status = retry_server_flight(client, server, input, output, 0);
    }
    if (check == X509_SERVER_ALPN_NO_MATCH) {
        assert(status == BHASH_TLS13_ERROR && bhash_tls13_get_alpn(server, 0, 0) == -1);
        assert(bhash_bio_read(output, (uintptr_t)wire, sizeof(wire)) == 7);
        assert(wire[0] == 21 && wire[5] == 2 && wire[6] == 120);
        assert(BIO_write(client_in, wire, 7) == 7);
        progress = SSL_do_handshake(client);
        assert(progress < 0 && SSL_get_error(client, progress) == SSL_ERROR_SSL);
        ERR_clear_error();
    } else if (check == X509_SERVER_NO_SIGNATURE || check == X509_SERVER_NO_CERT_SIGNATURE) {
        assert(status == BHASH_TLS13_ERROR && bhash_bio_pending(output) == 7);
        drain_client(output, client_in);
        progress = SSL_do_handshake(client);
        assert(progress <= 0 && SSL_get_error(client, progress) == SSL_ERROR_SSL);
        assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE);
        ERR_clear_error();
    } else {
        if (status != 0)
            fprintf(stderr, "%s server handshake case %d returned %ld\n", suite, check, (long)status);
        assert(status == 0 && bhash_bio_pending(output) > 0);
        drain_client(output, client_in);
        progress = SSL_do_handshake(client);
        if (check == X509_SERVER_OK || retry || check == X509_SERVER_ALPN_NO_OFFER) {
            if (progress != 1)
                ERR_print_errors_fp(stderr);
            assert(progress == 1 && SSL_is_init_finished(client) && !SSL_session_reused(client));
            assert(SSL_get_verify_result(client) == X509_V_OK);
            X509 *peer = SSL_get0_peer_certificate(client);
            assert(peer && X509_cmp(peer, leaf) == 0);
            check_server_staple(client, compat ? NULL : response);
            if (key_length) {
                int signature, digest;
                assert(SSL_get_peer_signature_type_nid(client, &signature) && signature == NID_rsassaPss);
                assert(SSL_get_peer_signature_nid(client, &digest) && digest == NID_sha256);
            }
            assert(SSL_get_negotiated_group(client) == NID_X25519);
            assert(strcmp(SSL_get_cipher_name(client), suite) == 0);
            feed_server(client_out, input);
            assert(bhash_tls13_step(server) == 1);
            check_alpn(server, client, check == X509_SERVER_ALPN);
            exchange_application_data(server, input, output, client, compat);
        } else {
            assert(progress <= 0 && SSL_get_error(client, progress) == SSL_ERROR_SSL);
            long verify = SSL_get_verify_result(client);
            if (check == X509_SERVER_WRONG_HOST)
                assert(verify == X509_V_ERR_HOSTNAME_MISMATCH);
            else
                assert(verify != X509_V_OK);
            ERR_clear_error();
            feed_server(client_out, input);
            assert(bhash_tls13_step(server) == BHASH_TLS13_ERROR);
        }
    }
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    SSL_free(client);
    SSL_CTX_free(ctx);
}

static void x509_server_handshake(X509 *leaf, X509 *issuer, X509 *anchor,
                                  const unsigned char *key, int key_length, enum x509_server_check check,
                                  int compat, const char *response)
{
    x509_server_cipher(leaf, issuer, anchor, key, key_length, check, compat, response, "TLS_CHACHA20_POLY1305_SHA256");
}

struct server_staple {
    bhash_tls13_ocsp_cache cache;
    const char *file;
    X509 *anchor;
    int verified;
};

static const struct server_staple *configure_staple(SSL_CTX *ctx, bhash_tls13 server)
{
    const struct server_staple *staple = SSL_CTX_get_app_data(ctx);
    if (staple) {
        const uintptr_t paths[] = {(uintptr_t)staple->file};
        unsigned char *der = NULL;
        int length = i2d_X509(staple->anchor, &der);
        assert(length > 0);
        if (staple->cache) {
            assert(bhash_tls13_server_set_ocsp_cache(server, staple->cache, (uintptr_t)der, length));
        } else {
            assert(bhash_tls13_server_set_ocsp_files(server, (uintptr_t)paths, 1));
            assert(bhash_tls13_server_verify_ocsp_staples(server, (uintptr_t)der, length) == staple->verified);
        }
        OPENSSL_free(der);
    }
    return staple;
}

static SSL_SESSION *ticket_server_handshake(SSL_CTX *ctx, const bhash_tls13_der_certificate *chain,
                                            const unsigned char seed[32], const char *sni,
                                            bhash_tls13_server_sessions sessions,
                                            SSL_SESSION *offered, int expect_reused,
                                            int ticket_limit)
{
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new();
    bhash_bio output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)chain, 1,
        (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    const struct server_staple *staple = configure_staple(ctx, server);
    assert(server && bhash_tls13_server_enable_resumption(server, sessions) == 1);
    assert(bhash_tls13_server_enable_resumption(server, sessions) == 0);
    if (ticket_limit > 0)
        assert(bhash_tls13_server_set_early_data(server, ticket_limit) == 1);

    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem());
    BIO *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    assert(SSL_set1_host(client, "server.example.test") == 1);
    assert(SSL_set_tlsext_host_name(client, sni));
    if (staple)
        assert(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    if (offered) {
        SSL_SESSION *copy = SSL_SESSION_dup(offered);
        assert(copy && SSL_SESSION_is_resumable(copy));
        if (expect_reused < 0) {
            unsigned char wrong_psk[32];
            random_bytes(wrong_psk, sizeof(wrong_psk));
            assert(SSL_SESSION_set1_master_key(copy, wrong_psk, sizeof(wrong_psk)) == 1);
            OPENSSL_cleanse(wrong_psk, sizeof(wrong_psk));
        }
        assert(SSL_set_session(client, copy) == 1);
        SSL_SESSION_free(copy);
    }

    int result = SSL_do_handshake(client);
    assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    if (offered) {
        const unsigned char *identity = NULL;
        size_t identity_length = 0;
        char *hello = NULL;
        SSL_SESSION_get0_ticket(offered, &identity, &identity_length);
        size_t hello_length = BIO_get_mem_data(client_out, &hello);
        assert(identity && identity_length == 32 && hello_length >= identity_length);
        size_t pos = 0;
        while (pos <= hello_length - identity_length && memcmp(hello + pos, identity, identity_length) != 0)
            pos++;
        assert(pos <= hello_length - identity_length);
    }
    feed_server(client_out, input);
    int64_t status = bhash_tls13_step(server);
    drain_client(output, client_in);
    result = SSL_do_handshake(client);
    SSL_SESSION *issued = NULL;
    if (expect_reused < 0) {
        assert(status == BHASH_TLS13_ERROR);
        assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
        assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_TLSV1_ALERT_DECRYPT_ERROR);
        ERR_clear_error();
    } else {
        if (result != 1)
            ERR_print_errors_fp(stderr);
        assert(status == 0 && result == 1 && SSL_session_reused(client) == expect_reused);
        assert(SSL_get_verify_result(client) == X509_V_OK);
        assert(SSL_get_negotiated_group(client) == NID_X25519);
        feed_server(client_out, input);
        assert(bhash_tls13_step(server) == 1);
        assert((bhash_bio_pending(output) > 0) == (ticket_limit >= 0));
        drain_client(output, client_in);
        if (ticket_limit >= 0) {
            unsigned char byte;
            result = SSL_read(client, &byte, 1);
            assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
            issued = SSL_get1_session(client);
            assert(issued && SSL_SESSION_is_resumable(issued) && SSL_SESSION_has_ticket(issued));
            assert(SSL_SESSION_get_max_early_data(issued) == (uint32_t)ticket_limit);
            if (staple)
                assert(SSL_SESSION_get_ticket_lifetime_hint(issued) <= 60);
        }
        exchange_application_data(server, input, output, client, expect_reused);
    }
    SSL_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    return issued;
}

enum early_server_case { EARLY_SERVER_ACCEPT, EARLY_SERVER_POLICY, EARLY_SERVER_STALE,
                         EARLY_SERVER_USED_TICKET, EARLY_SERVER_OVER_LIMIT, EARLY_SERVER_RETRY };

static void early_server_handshake(SSL_CTX *ctx, const bhash_tls13_der_certificate *chain,
                                   const unsigned char seed[32], bhash_tls13_server_sessions sessions,
                                   SSL_SESSION *ticket, enum early_server_case scenario, size_t length)
{
    unsigned char entropy[64], data[20001], plain[20001];
    random_bytes(entropy, sizeof(entropy));
    for (size_t i = 0; i < length; i++)
        data[i] = (unsigned char)(i * 37 + i / 19);
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)chain, 1,
        (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    const struct server_staple *staple = configure_staple(ctx, server);
    assert(server && bhash_tls13_server_enable_resumption(server, sessions) == 1);
    assert(bhash_tls13_server_set_early_data(server, 65537) == 0);
    if (scenario != EARLY_SERVER_POLICY)
        assert(bhash_tls13_server_set_early_data(server, 20000) == 1);

    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    SSL_SESSION *copy = SSL_SESSION_dup(ticket);
    assert(client && client_in && client_out && copy);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    if (staple)
        assert(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    if (scenario == EARLY_SERVER_RETRY)
        assert(SSL_set1_groups_list(client, "*P-256:X25519") == 1);
    assert(SSL_set1_host(client, "server.example.test") == 1);
    assert(SSL_set_tlsext_host_name(client, "server.example.test"));
    if (scenario == EARLY_SERVER_OVER_LIMIT)
        assert(SSL_SESSION_set_max_early_data(copy, sizeof(data)) == 1);
    assert(SSL_set_session(client, copy) == 1);
    SSL_SESSION_free(copy);

    size_t sent = 0;
    assert(SSL_write_early_data(client, data, length, &sent) == 1 && sent == length);
    int status = 0;
    size_t received = 0;
    unsigned char replay[4096];
    size_t replay_size = 0;
    if (staple && scenario == EARLY_SERVER_ACCEPT) {
        char *wire = NULL;
        replay_size = BIO_get_mem_data(client_out, &wire);
        assert(replay_size && replay_size <= sizeof(replay));
        memcpy(replay, wire, replay_size);
    }
    if (scenario == EARLY_SERVER_STALE)
        clock_offset = 12;
    while (BIO_ctrl_pending(client_out) > 0) {
        unsigned char wire[733];
        int n = BIO_read(client_out, wire, sizeof(wire));
        assert(n > 0 && bhash_bio_write(input, (uintptr_t)wire, n) == n);
        status = (int)bhash_tls13_step(server);
        unsigned char early_byte = 0xa5;
        if (status < 0) {
            assert(scenario == EARLY_SERVER_OVER_LIMIT);
            assert(bhash_tls13_read_early(server, (uintptr_t)&early_byte, 1) == BHASH_TLS13_ERROR && early_byte == 0xa5);
            break;
        }
        assert(status == 0);
        if (scenario == EARLY_SERVER_ACCEPT && received == 0 && length != 0) {
            int64_t n = bhash_tls13_read_early(server, (uintptr_t)plain, 1);
            assert(n == 0 || n == 1);
            received = (size_t)n;
        } else if (scenario != EARLY_SERVER_ACCEPT || length == 0) {
            if (scenario != EARLY_SERVER_OVER_LIMIT)
                assert(bhash_tls13_read_early(server, (uintptr_t)&early_byte, 1) == 0 && early_byte == 0xa5);
        }
    }
    if (scenario == EARLY_SERVER_OVER_LIMIT) {
        assert(status == BHASH_TLS13_ERROR && bhash_tls13_early_status(server) == BHASH_TLS13_ERROR);
    } else {
        assert(status == 0 && bhash_tls13_early_status(server) == BHASH_TLS13_EARLY_PENDING);
        assert(bhash_tls13_server_set_early_data(server, 0) == 0);
        if (scenario == EARLY_SERVER_RETRY)
            assert(retry_server_flight(client, server, input, output, 0) == 0);
        drain_client(output, client_in);
        int result = SSL_do_handshake(client);
        if (result != 1)
            ERR_print_errors_fp(stderr);
        assert(result == 1);
        if (SSL_session_reused(client) != (scenario != EARLY_SERVER_USED_TICKET))
            fprintf(stderr, "Unexpected session reuse for Bhash server early-data case %d\n", scenario);
        assert(SSL_session_reused(client) == (scenario != EARLY_SERVER_USED_TICKET));
        int accept = scenario == EARLY_SERVER_ACCEPT;
        assert(SSL_get_early_data_status(client) == (accept ? SSL_EARLY_DATA_ACCEPTED : SSL_EARLY_DATA_REJECTED));
        feed_server(client_out, input);
        assert(bhash_tls13_step(server) == 1);
        assert(bhash_tls13_early_status(server) == (accept ? BHASH_TLS13_EARLY_ACCEPTED : BHASH_TLS13_EARLY_REJECTED));
        assert(received == (size_t)(accept && length != 0));
        while (accept && received < length) {
            int64_t n = bhash_tls13_read_early(server, (uintptr_t)(plain + received), 817);
            assert(n > 0 && (size_t)n <= length - received);
            received += (size_t)n;
        }
        assert(bhash_tls13_read_early(server, (uintptr_t)plain, 1) == 0);
        if (accept)
            assert(memcmp(plain, data, length) == 0);
        drain_client(output, client_in);
        exchange_application_data(server, input, output, client, accept);
    }
    clock_offset = 0;
    SSL_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    if (replay_size) {
        // Feed the identical ClientHello and ciphertext to a fresh connection.
        random_bytes(entropy, sizeof(entropy));
        input = bhash_bio_new();
        output = bhash_bio_new();
        server = bhash_tls13_server_new_x509((uintptr_t)chain, 1,
            (uintptr_t)seed, (uintptr_t)entropy, input, output);
        assert(server && configure_staple(ctx, server));
        assert(bhash_tls13_server_enable_resumption(server, sessions));
        assert(bhash_tls13_server_set_early_data(server, TEST_EARLY_LIMIT));
        assert(bhash_bio_write(input, (uintptr_t)replay, replay_size) == (int64_t)replay_size);
        assert(bhash_tls13_step(server) == 0);
        unsigned char byte = 0xa5;
        assert(!bhash_tls13_read_early(server, (uintptr_t)&byte, 1) && byte == 0xa5);
        bhash_tls13_free(server);
        bhash_bio_free(input);
        bhash_bio_free(output);
    }
}

static void early_server_checks(SSL_CTX *ctx, const bhash_tls13_der_certificate *chain,
                                const unsigned char seed[32], bhash_tls13_server_sessions sessions)
{
    const char *host = "server.example.test";
    SSL_SESSION *ticket = ticket_server_handshake(ctx, chain, seed, host, sessions, NULL, 0, 20000);
    early_server_handshake(ctx, chain, seed, sessions, ticket, EARLY_SERVER_ACCEPT, 20000);
    early_server_handshake(ctx, chain, seed, sessions, ticket, EARLY_SERVER_USED_TICKET, 37);
    SSL_SESSION_free(ticket);

    const enum early_server_case cases[] = {
        EARLY_SERVER_ACCEPT, EARLY_SERVER_POLICY, EARLY_SERVER_STALE, EARLY_SERVER_OVER_LIMIT,
        EARLY_SERVER_RETRY
    };
    const size_t lengths[] = {0, 41, 57, 20001, 20000};
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        ticket = ticket_server_handshake(ctx, chain, seed, host, sessions, NULL, 0, 20000);
        early_server_handshake(ctx, chain, seed, sessions, ticket, cases[i], lengths[i]);
        SSL_SESSION_free(ticket);
    }
}

static SSL_SESSION *ticket_server_checks(X509 *leaf, X509 *other_leaf, X509 *anchor,
                                         const unsigned char seed[32],
                                         bhash_tls13_server_sessions cache)
{
    const char *host = "server.example.test";
    unsigned char *der = NULL, *other_der = NULL;
    int length = i2d_X509(leaf, &der);
    int other_length = i2d_X509(other_leaf, &other_der);
    assert(length > 0 && other_length > 0);
    bhash_tls13_der_certificate chain = {(uintptr_t)der, length};
    bhash_tls13_der_certificate other_chain = {(uintptr_t)other_der, other_length};
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), anchor) == 1);

    bhash_tls13_server_sessions isolated = bhash_tls13_server_sessions_new(1, 120);
    assert(cache && isolated);
    SSL_SESSION *original = ticket_server_handshake(ctx, &chain, seed, host, cache, NULL, 0, 0);
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, cache, original, -1, -1));
    SSL_SESSION *replacement = ticket_server_handshake(ctx, &chain, seed, host, cache, original, 1, 0);
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, cache, original, 0, 0));
    SSL_SESSION *isolated_ticket = ticket_server_handshake(ctx, &chain, seed, host, isolated, replacement, 0, 0);
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, isolated, NULL, 0, 0));
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, isolated, isolated_ticket, 0, 0));
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, "alias.example.test", cache, replacement, 0, 0));
    SSL_SESSION_free(ticket_server_handshake(ctx, &other_chain, seed, host, cache, replacement, 0, 0));
    SSL_SESSION *renewed = ticket_server_handshake(ctx, &chain, seed, host, cache, replacement, 1, 0);
    clock_offset = 121;
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, cache, renewed, 0, 0));
    clock_offset = 3700;
    SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, host, cache, NULL, 0, -1));
    clock_offset = 0;
    early_server_checks(ctx, &chain, seed, cache);
    SSL_SESSION *unauthenticated = ticket_server_handshake(ctx, &chain, seed, host, cache, NULL, 0, 4096);

    SSL_SESSION_free(renewed);
    SSL_SESSION_free(isolated_ticket);
    SSL_SESSION_free(replacement);
    SSL_SESSION_free(original);
    bhash_tls13_server_sessions_free(isolated);
    SSL_CTX_free(ctx);
    OPENSSL_free(other_der);
    OPENSSL_free(der);
    return unauthenticated;
}

struct captured_early_flight {
    unsigned char *data;
    size_t length;
};

struct mutual_tls_ticket {
    bhash_tls13_server_sessions cache;
    const unsigned char *stateless_key;
    bhash_tls13_server_ticket_keyring keyring;
    bhash_tls13_server_replay_cache replay;
    SSL_SESSION *offered;
    X509 *resumed_leaf;
    int64_t early_limit;
    int expect_early;
    int replay_first_flight;
    int expect_no_ticket;
    time_t post_auth_clock_offset;
    struct captured_early_flight *capture;
};

static void enable_mutual_tls_tickets(bhash_tls13 server, const struct mutual_tls_ticket *ticket)
{
    if (ticket->keyring)
        assert(bhash_tls13_server_enable_stateless_ticket_keyring(server, ticket->keyring,
                                                                  180, ticket->replay) == 1);
    else if (ticket->stateless_key)
        assert(bhash_tls13_server_enable_stateless_tickets(server, (uintptr_t)ticket->stateless_key,
                                                          180, ticket->replay) == 1);
    else
        assert(bhash_tls13_server_enable_resumption(server, ticket->cache) == 1);
}

static void reject_mutual_tls_replay(const bhash_tls13_der_certificate *chain,
                                    const unsigned char seed[32], const unsigned char *ca_der,
                                    int ca_length, time_t verify_time,
                                    const struct mutual_tls_ticket *ticket,
                                    const unsigned char *flight, size_t length)
{
    unsigned char entropy[64], fingerprint[32] = {0xa5}, byte = 0xa5;
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 replay = bhash_tls13_server_new_x509((uintptr_t)chain, 1,
        (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(replay);
    enable_mutual_tls_tickets(replay, ticket);
    assert(bhash_tls13_server_require_client_cert(replay, (uintptr_t)ca_der, ca_length, verify_time) == 1);
    assert(bhash_tls13_server_set_early_data(replay, ticket->early_limit) == 1);
    assert(bhash_bio_write(input, (uintptr_t)flight, length) == (int64_t)length);
    assert(bhash_tls13_step(replay) == 0 && bhash_bio_pending(output) > 0);
    assert(bhash_tls13_read_early(replay, (uintptr_t)&byte, 1) == 0 && byte == 0xa5);
    assert(bhash_tls13_server_early_client_cert_sha256(replay, (uintptr_t)fingerprint) == 0);
    assert(bhash_tls13_server_client_cert_sha256(replay, (uintptr_t)fingerprint) == 0 && fingerprint[0] == 0xa5);
    bhash_tls13_free(replay);
    bhash_bio_free(input);
    bhash_bio_free(output);
}

struct ca_locations {
    const char *file;
    const char *directory;
    const char *crl;
    const uintptr_t *ocsp;
    int ocsp_count;
    int reject;
    const struct server_status *server_status;
};

static void require_client_identity(bhash_tls13 server, uintptr_t ca, int length,
                                    time_t now, const struct ca_locations *store)
{
    if (store && (store->file || store->directory || (!store->crl && !store->ocsp))) {
        assert(!bhash_tls13_server_require_client_cert_store(server, (uintptr_t)"", 0, now));
        assert(!bhash_tls13_server_require_client_cert_store(server, 0, (uintptr_t)"", now));
        assert(!bhash_tls13_server_require_client_cert_store(server, (uintptr_t)store->file,
                                                            (uintptr_t)store->directory, -1));
        assert(bhash_tls13_server_require_client_cert_store(server, (uintptr_t)store->file,
                                                           (uintptr_t)store->directory, now) == 1);
        assert(!bhash_tls13_server_require_client_cert(server, ca, length, now));
    } else {
        assert(bhash_tls13_server_require_client_cert(server, ca, length, now) == 1);
    }
    if (store && store->crl) {
        assert(!bhash_tls13_server_set_client_crl_file(server, 0));
        assert(!bhash_tls13_server_set_client_crl_file(server, (uintptr_t)""));
        assert(!bhash_tls13_server_set_client_crl_file(server, (uintptr_t)"build/nonexistent.crl"));
        assert(bhash_tls13_server_set_client_crl_file(server, (uintptr_t)store->crl));
        assert(!bhash_tls13_server_set_client_crl_file(server, (uintptr_t)store->crl));
    }
    if (store && store->ocsp) {
        const uintptr_t absent[] = {store->ocsp[0], (uintptr_t)"build/no-such-ocsp.der"};
        assert(!bhash_tls13_server_set_client_ocsp_files(server, 0, 1));
        assert(!bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)store->ocsp, 0));
        assert(!bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)store->ocsp, 33));
        assert(!bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)absent, 2));
        assert(bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)store->ocsp, store->ocsp_count));
        assert(!bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)store->ocsp, store->ocsp_count));
    }
}

static SSL_SESSION *mutual_tls_chain_with_key(X509 *server_leaf, X509 *server_ca,
                                        const unsigned char seed[], int key_size, X509 *client_ca,
                                        X509 *client_leaf, EVP_PKEY *client_key,
                                        time_t verify_time, X509 *sent_issuer, int expected_alert,
                                        const struct mutual_tls_ticket *ticket, const struct ca_locations *store)
{
    unsigned char *leaf_der = NULL, *ca_der = NULL;
    int leaf_length = i2d_X509(server_leaf, &leaf_der);
    int ca_length = i2d_X509(client_ca, &ca_der);
    assert(leaf_length > 0 && ca_length > 0);
    const bhash_tls13_der_certificate chain = {(uintptr_t)leaf_der, leaf_length};
    unsigned char entropy[64], fingerprint[32], expected[32];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    bhash_tls13 server = key_size
        ? bhash_tls13_server_new_x509_p256((uintptr_t)&chain, 1, (uintptr_t)seed, key_size,
                                           (uintptr_t)entropy, input, output)
        : bhash_tls13_server_new_x509((uintptr_t)&chain, 1, (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(server);
    int send_ca = sent_issuer != NULL;
    if (ticket && !send_ca) {
        enable_mutual_tls_tickets(server, ticket);
        assert(bhash_tls13_server_set_early_data(server, ticket->early_limit) == 1);
    }
    require_client_identity(server, (uintptr_t)ca_der, ca_length, verify_time, store);
    if (ticket && send_ca) {
        enable_mutual_tls_tickets(server, ticket);
        assert(bhash_tls13_server_set_early_data(server, ticket->early_limit) == 1);
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), server_ca) == 1);
    SSL_CTX_set_mode(ctx, SSL_MODE_NO_AUTO_CHAIN);
    if (!send_ca)
        SSL_CTX_clear_options(ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);

    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    assert(SSL_set1_host(client, "server.example.test") == 1);
    assert(SSL_set_tlsext_host_name(client, "server.example.test"));
    if (key_size)
        assert(SSL_set1_sigalgs_list(client, "ecdsa_secp256r1_sha256"));
    int expect_reused = ticket && ticket->resumed_leaf;
    if (ticket && ticket->offered) {
        SSL_SESSION *copy = SSL_SESSION_dup(ticket->offered);
        assert(copy && SSL_SESSION_is_resumable(copy) && SSL_set_session(client, copy) == 1);
        SSL_SESSION_free(copy);
    }
    if (client_leaf != NULL) {
        assert(SSL_use_certificate(client, client_leaf) == 1);
        assert(SSL_use_PrivateKey(client, client_key) == 1 && SSL_check_private_key(client) == 1);
        if (send_ca)
            assert(SSL_add1_chain_cert(client, sent_issuer) == 1);
    }
    int tried_early = ticket && ticket->offered && SSL_SESSION_get_max_early_data(ticket->offered) > 0;
    int expect_early = ticket && ticket->expect_early;
    static const unsigned char early_payload[] = "read-only mTLS request";
    unsigned char early_plain[sizeof(early_payload)];
    int result;
    if (tried_early) {
        size_t written = 0;
        assert(SSL_write_early_data(client, early_payload, sizeof(early_payload), &written) == 1);
        assert(written == sizeof(early_payload));
    } else {
        result = SSL_do_handshake(client);
        assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    }
    unsigned char *replay_flight = NULL;
    size_t replay_length = 0;
    if (ticket && ticket->offered) {
        const unsigned char *identity = NULL;
        size_t identity_length = 0;
        char *hello = NULL;
        SSL_SESSION_get0_ticket(ticket->offered, &identity, &identity_length);
        size_t hello_length = BIO_get_mem_data(client_out, &hello);
        assert(identity && identity_length == ((ticket->stateless_key || ticket->keyring) ? 257 : 32) &&
               hello_length >= identity_length);
        size_t pos = 0;
        while (pos <= hello_length - identity_length && memcmp(hello + pos, identity, identity_length) != 0)
            pos++;
        assert(pos <= hello_length - identity_length);
        if (ticket->capture) {
            assert(!ticket->capture->data);
            ticket->capture->data = OPENSSL_memdup(hello, hello_length);
            assert(ticket->capture->data);
            ticket->capture->length = hello_length;
        }
        if (ticket->replay_first_flight) {
            replay_flight = OPENSSL_memdup(hello, hello_length);
            assert(replay_flight);
            replay_length = hello_length;
        }
    }
    feed_server(client_out, input);
    assert(bhash_tls13_step(server) == 0);
    assert(bhash_tls13_server_early_client_cert_sha256(server, (uintptr_t)fingerprint) == expect_early);
    if (expect_early) {
        unsigned int n = 0;
        assert(expect_reused && X509_digest(ticket->resumed_leaf, EVP_sha256(), expected, &n) == 1);
        assert(n == sizeof(expected) && memcmp(fingerprint, expected, sizeof(expected)) == 0);
        assert(bhash_tls13_read_early(server, (uintptr_t)early_plain, sizeof(early_plain)) == sizeof(early_plain));
        assert(memcmp(early_plain, early_payload, sizeof(early_plain)) == 0);
    }
    assert(bhash_tls13_read_early(server, (uintptr_t)early_plain, sizeof(early_plain)) == 0);
    if (replay_flight) {
        reject_mutual_tls_replay(&chain, seed, ca_der, ca_length, verify_time, ticket, replay_flight, replay_length);
        OPENSSL_free(replay_flight);
    }
    OPENSSL_free(leaf_der);
    OPENSSL_free(ca_der);
    memset(fingerprint, 0xa5, sizeof(fingerprint));
    assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
    assert(bhash_tls13_write(server, (uintptr_t)fingerprint, 1) == BHASH_TLS13_ERROR);
    drain_client(output, client_in);
    result = SSL_do_handshake(client);
    if (result != 1)
        ERR_print_errors_fp(stderr);
    if (SSL_session_reused(client) != expect_reused)
        fprintf(stderr, "mTLS resumption expected %d, got %d (offered=%d early=%d alert=%d clock_offset=%lld)\n",
                expect_reused, SSL_session_reused(client), ticket && ticket->offered, tried_early,
                expected_alert, (long long)clock_offset);
    assert(result == 1 && SSL_session_reused(client) == expect_reused && SSL_get_verify_result(client) == X509_V_OK);
    if (tried_early)
        assert(SSL_get_early_data_status(client) == (expect_early ? SSL_EARLY_DATA_ACCEPTED : SSL_EARLY_DATA_REJECTED));
    assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
    int64_t status = 0;
    while (BIO_ctrl_pending(client_out) > 0 && status == 0) {
        unsigned char wire[197];
        int n = BIO_read(client_out, wire, sizeof(wire));
        assert(n > 0 && bhash_bio_write(input, (uintptr_t)wire, n) == n);
        status = bhash_tls13_step(server);
    }
    SSL_SESSION *issued = NULL;
    if (expected_alert == 0) {
        unsigned int n = 0;
        if (status != 1) {
            fprintf(stderr, "mTLS handshake (send_ca=%d) returned %ld, %zu client bytes left\n",
                    send_ca, (long)status, (size_t)BIO_ctrl_pending(client_out));
            drain_client(output, client_in);
            result = SSL_read(client, expected, sizeof(expected));
            fprintf(stderr, "OpenSSL read returned %d, error %d\n", result, SSL_get_error(client, result));
            ERR_print_errors_fp(stderr);
        }
        assert(status == 1 && BIO_ctrl_pending(client_out) == 0);
        if (key_size) {
            int signature, digest;
            assert(SSL_get_peer_signature_type_nid(client, &signature) && signature == NID_X9_62_id_ecPublicKey);
            assert(SSL_get_peer_signature_nid(client, &digest) && digest == NID_sha256);
        }
        X509 *identity = expect_reused ? ticket->resumed_leaf : client_leaf;
        assert(identity && X509_digest(identity, EVP_sha256(), expected, &n) == 1 && n == sizeof(expected));
        assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 1);
        assert(memcmp(fingerprint, expected, sizeof(expected)) == 0);
        assert(bhash_tls13_server_early_client_cert_sha256(server, (uintptr_t)fingerprint) == expect_early);
        if (expect_early)
            assert(memcmp(fingerprint, expected, sizeof(expected)) == 0);
        assert(bhash_tls13_early_status(server) == (tried_early ?
            (expect_early ? BHASH_TLS13_EARLY_ACCEPTED : BHASH_TLS13_EARLY_REJECTED) :
            BHASH_TLS13_EARLY_NOT_OFFERED));
        int expect_ticket = ticket && !ticket->expect_no_ticket;
        assert((bhash_bio_pending(output) > 0) == expect_ticket);
        if (expect_ticket) {
            drain_client(output, client_in);
            result = SSL_read(client, expected, sizeof(expected));
            assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
            issued = SSL_get1_session(client);
            assert(issued && SSL_SESSION_has_ticket(issued) && SSL_SESSION_is_resumable(issued));
            if (SSL_SESSION_get_max_early_data(issued) != (uint32_t)ticket->early_limit)
                fprintf(stderr, "mTLS ticket early limit %u, expected %ld (offered=%d reused=%d)\n",
                        SSL_SESSION_get_max_early_data(issued), (long)ticket->early_limit,
                        tried_early, expect_reused);
            assert(SSL_SESSION_get_max_early_data(issued) == (uint32_t)ticket->early_limit);
        }
        exchange_application_data(server, input, output, client, send_ca);
    } else {
        assert(status == BHASH_TLS13_ERROR);
        assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
        assert(bhash_tls13_server_early_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
        assert(fingerprint[0] == 0xa5 && bhash_tls13_read(server, (uintptr_t)fingerprint, 1) == BHASH_TLS13_ERROR);
        drain_client(output, client_in);
        result = SSL_read(client, expected, sizeof(expected));
        assert(result <= 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
        int alert = ERR_GET_REASON(ERR_peek_last_error());
        if (alert != expected_alert)
            ERR_print_errors_fp(stderr);
        else
            ERR_clear_error();
        assert(alert == expected_alert);
    }
    SSL_free(client);
    SSL_CTX_free(ctx);
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    return issued;
}

static SSL_SESSION *mutual_tls_chain_handshake(X509 *server_leaf, X509 *server_ca,
                                        const unsigned char seed[32], X509 *client_ca,
                                        X509 *client_leaf, EVP_PKEY *client_key,
                                        time_t verify_time, X509 *sent_issuer, int expected_alert,
                                        const struct mutual_tls_ticket *ticket, const struct ca_locations *store)
{
    return mutual_tls_chain_with_key(server_leaf, server_ca, seed, 0, client_ca, client_leaf, client_key,
                                     verify_time, sent_issuer, expected_alert, ticket, store);
}

static SSL_SESSION *mutual_tls_handshake(X509 *server_leaf, X509 *server_ca,
                                        const unsigned char seed[32], X509 *client_ca,
                                        X509 *client_leaf, EVP_PKEY *client_key,
                                        time_t verify_time, int send_ca, int expected_alert,
                                        const struct mutual_tls_ticket *ticket)
{
    return mutual_tls_chain_handshake(server_leaf, server_ca, seed, client_ca, client_leaf,
                                      client_key, verify_time, send_ca ? client_ca : NULL, expected_alert, ticket, NULL);
}

struct post_auth_requests {
    unsigned char contexts[2][32];
    unsigned char ticket_nonces[3][8];
    size_t count;
    size_t tickets;
};

static void track_post_auth_request(int write, int version, int type, const void *message,
                                    size_t length, SSL *ssl, void *arg)
{
    (void)version;
    (void)ssl;
    const unsigned char *data = message;
    struct post_auth_requests *requests = arg;
    if (!write && type == SSL3_RT_HANDSHAKE && length > 0 && data[0] == SSL3_MT_CERTIFICATE_REQUEST) {
        assert(length == 79 && data[4] == 32 && requests->count < 2);
        const unsigned char schemes[] = {9, 5, 9, 4, 9, 6, 5, 3};
        assert(!memcmp(data + 51, schemes, sizeof(schemes)));
        assert(!memcmp(data + 71, schemes, sizeof(schemes)));
        memcpy(requests->contexts[requests->count++], data + 5, 32);
    } else if (!write && type == SSL3_RT_HANDSHAKE && length > 0 && data[0] == SSL3_MT_NEWSESSION_TICKET) {
        assert(length >= 57 && data[12] == 8 && requests->tickets < 3);
        for (size_t i = 0; i < requests->tickets; i++)
            assert(memcmp(requests->ticket_nonces[i], data + 13, 8) != 0);
        memcpy(requests->ticket_nonces[requests->tickets++], data + 13, 8);
    }
}

static void post_auth_handshake(SSL_CTX *ctx, const bhash_tls13_der_certificate *chain,
                                const unsigned char seed[32], X509 *client_ca,
                                X509 *client_leaf, X509 *second_leaf, EVP_PKEY *client_key, X509 *issuer,
                                time_t now, int offer, int alert,
                                const struct mutual_tls_ticket *tickets, SSL_SESSION *ticket,
                                SSL_SESSION **issued, const unsigned char *rotated_key,
                                const struct ca_locations *revocation)
{
    unsigned char entropy[64], request_entropy[24], fingerprint[32] = {0xa5};
    unsigned char *ca_der = NULL;
    int ca_length = i2d_X509(client_ca, &ca_der);
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output && ca_length > 0);
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)chain, 1,
        (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(server && bhash_tls13_server_enable_post_handshake_auth(server) == 1);
    if (revocation && revocation->crl)
        assert(bhash_tls13_server_set_client_crl_file(server, (uintptr_t)revocation->crl));
    if (revocation && revocation->ocsp)
        assert(bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)revocation->ocsp, revocation->ocsp_count));
    if (tickets)
        enable_mutual_tls_tickets(server, tickets);
    if (issued)
        assert(bhash_tls13_server_set_early_data(server, 4096) == 1);
    assert(bhash_tls13_server_post_handshake_auth_status(server) == BHASH_TLS13_POST_HANDSHAKE_AUTH_UNAVAILABLE);

    SSL *client = SSL_new(ctx);
    BIO *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    assert(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);
    SSL_set_post_handshake_auth(client, offer);
    struct post_auth_requests requests = {0};
    SSL_set_msg_callback(client, track_post_auth_request);
    SSL_set_msg_callback_arg(client, &requests);
    assert(SSL_set_max_send_fragment(client, 512) == 1);
    assert(SSL_set1_host(client, "server.example.test") == 1);
    assert(SSL_set_tlsext_host_name(client, "server.example.test"));
    if (ticket)
        assert(SSL_SESSION_is_resumable(ticket) && SSL_set_session(client, ticket) == 1);
    if (client_leaf) {
        assert(SSL_use_certificate(client, client_leaf) == 1);
        assert(SSL_use_PrivateKey(client, client_key) == 1 && SSL_check_private_key(client) == 1);
        if (issuer)
            assert(SSL_add1_chain_cert(client, issuer) == 1);
    }

    int result = SSL_do_handshake(client);
    assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    feed_server(client_out, input);
    assert(bhash_tls13_step(server) == 0);
    drain_client(output, client_in);
    assert(SSL_do_handshake(client) == 1);
    assert(SSL_session_reused(client) == (ticket != NULL) && SSL_get_verify_result(client) == X509_V_OK);
    feed_server(client_out, input);
    assert(bhash_tls13_step(server) == 1);
    drain_client(output, client_in);
    if (tickets) {
        unsigned char byte;
        result = SSL_read(client, &byte, 1);
        assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ && requests.tickets == 1);
        assert(SSL_SESSION_get_max_early_data(SSL_get_session(client)) == (issued ? 4096u : 0u));
    }
    if (rotated_key)
        assert(bhash_tls13_server_ticket_keyring_set_keys(tickets->keyring, (uintptr_t)rotated_key, 1) == 1);
    if (tickets && tickets->post_auth_clock_offset != 0)
        clock_offset = tickets->post_auth_clock_offset;
    assert(requests.count == 0);
    assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
    assert(fingerprint[0] == 0xa5);
    assert(bhash_tls13_server_post_handshake_auth_status(server) ==
           (offer ? BHASH_TLS13_POST_HANDSHAKE_AUTH_READY : BHASH_TLS13_POST_HANDSHAKE_AUTH_UNAVAILABLE));

    // Exercise a client traffic key update before the authentication exchange.
    const unsigned char message[] = "application traffic before authentication";
    assert(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED) == 1);
    server_write(client, message, sizeof(message));
    expect_client_data(server, input, client_out, message, sizeof(message));
    random_bytes(request_entropy, sizeof(request_entropy));
    if (!offer) {
        assert(bhash_tls13_server_request_client_cert(server, (uintptr_t)ca_der, ca_length,
                                                     now, (uintptr_t)request_entropy) == 0);
        assert(bhash_bio_pending(output) == 0 && requests.count == 0);
    }

    for (int round = 0; offer && round < (second_leaf ? 2 : 1); round++) {
        if (round != 0) {
            assert(SSL_use_certificate(client, second_leaf) == 1 && SSL_check_private_key(client) == 1);
            random_bytes(request_entropy, sizeof(request_entropy));
        }
        if (round == 0 || tickets) {
            assert(bhash_tls13_server_request_client_cert(server, (uintptr_t)ca_der, ca_length,
                                                         now, (uintptr_t)request_entropy) == 1);
        } else {
            char path[] = "build/client-pha.XXXXXX";
            int fd = mkstemp(path);
            assert(fd >= 0);
            FILE *file = fdopen(fd, "w");
            assert(file && PEM_write_X509(file, client_ca) && fclose(file) == 0);
            assert(bhash_tls13_server_request_client_cert_store(server, (uintptr_t)path, 0,
                                                               now, (uintptr_t)request_entropy) == 1);
            assert(unlink(path) == 0);
        }
        assert(bhash_tls13_server_post_handshake_auth_status(server) == BHASH_TLS13_POST_HANDSHAKE_AUTH_PENDING);
        assert(bhash_tls13_server_request_client_cert(server, (uintptr_t)ca_der, ca_length,
                                                     now, (uintptr_t)request_entropy) == 0);
        server_write(client, message, sizeof(message));
        expect_client_data(server, input, client_out, message, sizeof(message));
        assert(bhash_tls13_server_post_handshake_auth_status(server) == BHASH_TLS13_POST_HANDSHAKE_AUTH_PENDING);
        drain_client(output, client_in);
        unsigned char byte = 0;
        result = SSL_read(client, &byte, 1);
        assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
        assert(requests.count == (size_t)round + 1 && BIO_ctrl_pending(client_out) > 0);
        int64_t read = 0;
        while (BIO_ctrl_pending(client_out) > 0 && read == 0) {
            unsigned char wire[73];
            int n = BIO_read(client_out, wire, sizeof(wire));
            assert(n > 0 && bhash_bio_write(input, (uintptr_t)wire, n) == n);
            read = bhash_tls13_read(server, (uintptr_t)&byte, 1);
            if (bhash_tls13_server_post_handshake_auth_status(server) == BHASH_TLS13_POST_HANDSHAKE_AUTH_PENDING) {
                assert(bhash_bio_pending(output) == 0);
                if (round == 0)
                    assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
            }
        }
        if (alert) {
            assert(read == BHASH_TLS13_ERROR);
            assert(bhash_tls13_server_post_handshake_auth_status(server) == BHASH_TLS13_ERROR);
            assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 0);
            drain_client(output, client_in);
            result = SSL_read(client, &byte, 1);
            assert(result <= 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
            assert(ERR_GET_REASON(ERR_peek_last_error()) == alert);
            ERR_clear_error();
            assert(requests.tickets == (size_t)(tickets != NULL));
            break;
        }
        unsigned char expected[32];
        unsigned int n = 0;
        assert(read == 0 && bhash_tls13_server_post_handshake_auth_status(server) ==
                           BHASH_TLS13_POST_HANDSHAKE_AUTH_AUTHENTICATED);
        assert(X509_digest(round == 0 ? client_leaf : second_leaf, EVP_sha256(), expected, &n) == 1 && n == 32);
        assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)fingerprint) == 1);
        assert(memcmp(fingerprint, expected, sizeof(expected)) == 0);
        assert((bhash_bio_pending(output) > 0) == (tickets != NULL));
        if (tickets) {
            drain_client(output, client_in);
            result = SSL_read(client, &byte, 1);
            assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
            assert(requests.tickets == (size_t)round + 2);
            SSL_SESSION *new_ticket = SSL_get1_session(client);
            assert(new_ticket && SSL_SESSION_has_ticket(new_ticket) && SSL_SESSION_is_resumable(new_ticket));
            assert(SSL_SESSION_get_max_early_data(new_ticket) == (issued ? 4096u : 0u));
            if (issued)
                issued[round] = new_ticket;
            else
                SSL_SESSION_free(new_ticket);
        }
    }
    if (second_leaf)
        assert(requests.count == 2 && memcmp(requests.contexts[0], requests.contexts[1], 32) != 0);
    if (!alert)
        exchange_application_data(server, input, output, client, offer);
    OPENSSL_free(ca_der);
    SSL_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
}

static void write_client_crl(FILE *out, X509 *issuer, EVP_PKEY *key, X509 *revoked,
                             time_t first, time_t next);

static void write_client_ocsp(const char *path, X509 *issuer, X509 *leaf, X509 *signer,
                              EVP_PKEY *key, int status, time_t start, time_t end)
{
    OCSP_BASICRESP *basic = OCSP_BASICRESP_new();
    OCSP_CERTID *id = OCSP_cert_to_id(EVP_sha256(), leaf, issuer);
    ASN1_TIME *first = ASN1_TIME_set(NULL, start);
    ASN1_TIME *next = end ? ASN1_TIME_set(NULL, end) : NULL;
    assert(basic && id && first && (!end || next));
    assert(OCSP_basic_add1_status(basic, id, status, OCSP_REVOKED_STATUS_UNSPECIFIED,
                                  status == V_OCSP_CERTSTATUS_REVOKED ? first : NULL, first, next));
    const EVP_MD *digest = EVP_PKEY_is_a(key, "ED25519") ? NULL : EVP_sha256();
    unsigned long flags = signer == issuer ? OCSP_NOCERTS : 0;
    assert(OCSP_basic_sign(basic, signer, key, digest, NULL, flags | OCSP_RESPID_KEY));
    OCSP_RESPONSE *response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    unsigned char *der = NULL;
    assert(response);
    int size = i2d_OCSP_RESPONSE(response, &der);
    FILE *out = fopen(path, "wb");
    assert(size > 0 && out && fwrite(der, 1, size, out) == (size_t)size && !fclose(out));
    OPENSSL_free(der);
    OCSP_RESPONSE_free(response);
    OCSP_BASICRESP_free(basic);
    OCSP_CERTID_free(id);
    ASN1_TIME_free(first);
    ASN1_TIME_free(next);
}

static void post_auth_checks(X509 *server_leaf, X509 *server_ca, const unsigned char seed[32],
                             X509 *client_ca, EVP_PKEY *ca_key, X509 *client_leaf,
                             X509 *foreign_ca, X509 *foreign, EVP_PKEY *client_key, time_t now)
{
    unsigned char *der = NULL;
    int length = i2d_X509(server_leaf, &der);
    assert(length > 0);
    const bhash_tls13_der_certificate chain = {(uintptr_t)der, length};
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_mode(ctx, SSL_MODE_NO_AUTO_CHAIN);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), server_ca) == 1);

    EVP_PKEY *ed_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    assert(ed_key);
    X509 *ed_leaf = make_cert(ed_key, client_ca, ca_key, 73, now - 600, now + 600, NULL, "clientAuth");
    post_auth_handshake(ctx, &chain, seed, client_ca, ed_leaf, NULL, ed_key, NULL,
                        now, 1, 0, NULL, NULL, NULL, NULL, NULL);
    X509_free(ed_leaf);
    // The post-handshake request must also resolve a peer-supplied intermediate.
    EVP_PKEY *issuer_key = rsa_key(2048);
    X509 *issuer = make_cert(issuer_key, client_ca, ca_key, 75, now - 600, now + 600, NULL, NULL);
    assert(X509_NAME_add_entry_by_txt(X509_get_subject_name(issuer), "OU", MBSTRING_ASC,
                                      (const unsigned char *)"Client issuer", -1, -1, 0) == 1);
    replace_extension(issuer, client_ca, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    replace_extension(issuer, client_ca, NID_key_usage, "critical,keyCertSign");
    assert(X509_sign(issuer, ca_key, EVP_sha256()) > 0);
    X509 *root = X509_dup(client_ca);
    assert(root);
    replace_extension(root, root, NID_basic_constraints, "critical,CA:TRUE,pathlen:1");
    assert(X509_sign(root, ca_key, EVP_sha256()) > 0);
    ed_leaf = make_cert(ed_key, issuer, issuer_key, 76, now - 600, now + 600, NULL, "clientAuth");
    post_auth_handshake(ctx, &chain, seed, root, ed_leaf, NULL, ed_key, issuer,
                        now, 1, 0, NULL, NULL, NULL, NULL, NULL);
    X509_free(root);
    X509_free(issuer);
    EVP_PKEY_free(issuer_key);
    X509_free(ed_leaf);
    EVP_PKEY_free(ed_key);
    X509 *second = make_cert(client_key, client_ca, ca_key, 36, now - 600, now + 600, NULL, "clientAuth");
    // Post-handshake authentication applies the same CRL policy to a new client identity.
    X509 *crl_ca = X509_dup(client_ca);
    assert(crl_ca);
    replace_extension(crl_ca, crl_ca, NID_key_usage, "critical,keyCertSign,cRLSign");
    assert(X509_sign(crl_ca, ca_key, EVP_sha256()) > 0);
    char crl_path[] = "build/pha-crl.XXXXXX";
    int fd = mkstemp(crl_path);
    assert(fd >= 0);
    FILE *crl = fdopen(fd, "w");
    assert(crl);
    write_client_crl(crl, crl_ca, ca_key, second, now - 60, now + 120);
    assert(!fclose(crl));
    const struct ca_locations crl_policy = {.crl = crl_path};
    post_auth_handshake(ctx, &chain, seed, crl_ca, client_leaf, NULL, client_key, NULL,
                        now, 1, 0, NULL, NULL, NULL, NULL, &crl_policy);
    post_auth_handshake(ctx, &chain, seed, crl_ca, second, NULL, client_key, NULL,
                        now, 1, SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED, NULL, NULL, NULL, NULL, &crl_policy);
    assert(!unlink(crl_path));
    X509_free(crl_ca);
    char ocsp_path[] = "build/pha-ocsp.XXXXXX";
    fd = mkstemp(ocsp_path);
    assert(fd >= 0 && !close(fd));
    const uintptr_t responses[] = {(uintptr_t)ocsp_path};
    const struct ca_locations ocsp_policy = {.ocsp = responses, .ocsp_count = 1};
    write_client_ocsp(ocsp_path, client_ca, client_leaf, client_ca, ca_key,
                      V_OCSP_CERTSTATUS_GOOD, now - 60, now + 120);
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        time(NULL), 1, 0, NULL, NULL, NULL, NULL, &ocsp_policy);
    write_client_ocsp(ocsp_path, client_ca, client_leaf, client_ca, ca_key,
                      V_OCSP_CERTSTATUS_REVOKED, now - 60, now + 120);
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        time(NULL), 1, SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED, NULL, NULL, NULL, NULL, &ocsp_policy);
    assert(!unlink(ocsp_path));
    // Switch to a PEM bundle on the second request, with the same trusted CA.
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, second, client_key, NULL,
                        now, 1, 0, NULL, NULL, NULL, NULL, NULL);
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(24, 3600);
    assert(cache);
    const struct mutual_tls_ticket stateful = {.cache = cache};
    SSL_SESSION *issued[2] = {NULL, NULL};
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, second, client_key, NULL,
                        now, 1, 0, &stateful, NULL, issued, NULL, NULL);
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        now, 1, 0, &stateful, NULL, NULL, NULL, NULL);
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        now, 0, 0, NULL, NULL, NULL, NULL, NULL);
    post_auth_handshake(ctx, &chain, seed, client_ca, NULL, NULL, NULL, NULL,
                        now, 1, SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &stateful, NULL, NULL, NULL, NULL);
    post_auth_handshake(ctx, &chain, seed, client_ca, foreign, NULL, client_key, NULL,
                        now, 1, SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, &stateful, NULL, NULL, NULL, NULL);
    SSL_SESSION *ticket = ticket_server_handshake(ctx, &chain, seed, "server.example.test",
                                                  cache, NULL, 0, 0);
    SSL_SESSION *issued_after_resumption = NULL;
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        now, 1, 0, &stateful, ticket, &issued_after_resumption, NULL, NULL);
    SSL_SESSION_free(ticket);

    X509 *authenticated[] = {client_leaf, second, client_leaf};
    SSL_SESSION *early_tickets[] = {issued[0], issued[1], issued_after_resumption};
    for (size_t i = 0; i < sizeof(authenticated)/sizeof(authenticated[0]); i++) {
        SSL_SESSION *original = early_tickets[i];
        assert(original && SSL_SESSION_get_ticket_lifetime_hint(original) <= 600);
        assert(SSL_SESSION_get_max_early_data(original) == 4096);
        // The original client CA is required even when the ordinary server
        // uses the same cache and serving certificate.
        SSL_SESSION_free(ticket_server_handshake(ctx, &chain, seed, "server.example.test",
                                                  cache, original, 0, 0));
        struct mutual_tls_ticket attempt = {.cache = cache, .offered = original, .early_limit = 4096};
        assert(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca, NULL, NULL,
                                    now + 601, 0, SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
        if (i == 0)
            SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, foreign_ca, foreign, client_key,
                                                 now, 0, 0, &attempt));
        attempt.resumed_leaf = authenticated[i];
        attempt.expect_early = 1;
        attempt.replay_first_flight = 1;
        SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, client_ca,
                                                        NULL, NULL, now, 0, 0, &attempt);
        assert(SSL_SESSION_get_ticket_lifetime_hint(replacement) <= SSL_SESSION_get_ticket_lifetime_hint(original));

        attempt.replay_first_flight = 0;
        attempt.expect_early = 0;
        attempt.resumed_leaf = NULL;
        assert(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca, NULL, NULL,
                                    now, 0, SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);

        attempt.offered = replacement;
        attempt.resumed_leaf = authenticated[i];
        // Reject early data by policy or age without losing the 1-RTT identity.
        if (i == 0)
            attempt.early_limit = 0;
        else if (i == 1)
            clock_offset = 12;
        else
            attempt.expect_early = 1;
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca,
                                             NULL, NULL, now, 0, 0, &attempt));
        clock_offset = 0;
        SSL_SESSION_free(replacement);
        SSL_SESSION_free(original);
    }
    bhash_tls13_server_sessions_free(cache);
    unsigned char ticket_key[32], previous_key[32], generation[32];
    random_bytes(ticket_key, sizeof(ticket_key));
    random_bytes(previous_key, sizeof(previous_key));
    random_bytes(generation, sizeof(generation));
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new(2, (uintptr_t)generation);
    bhash_tls13_server_ticket_keyring keyring = bhash_tls13_server_ticket_keyring_new((uintptr_t)previous_key, 1);
    assert(replay && keyring);
    struct mutual_tls_ticket stateless = {.keyring = keyring, .replay = replay, .early_limit = 4096};
    SSL_SESSION *post_auth_ticket = NULL;
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        now, 1, 0, &stateless, NULL, &post_auth_ticket, ticket_key, NULL);
    bhash_tls13_server_ticket_keyring_free(keyring);
    stateless.keyring = 0;
    stateless.stateless_key = ticket_key;
    stateless.offered = post_auth_ticket;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca, NULL, NULL,
                                now + 601, 0, SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &stateless) == NULL);
    stateless.resumed_leaf = client_leaf;
    stateless.expect_early = 1;
    stateless.replay_first_flight = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca, NULL, NULL,
                                         now, 0, 0, &stateless));
    SSL_SESSION_free(post_auth_ticket);
    bhash_tls13_server_replay_cache_free(replay);
    puts("OpenSSL client post-authentication tickets after live key rotation, identity and 0-RTT replay protection passed");

    fixed_clock = now;
    random_bytes(generation, sizeof(generation));
    replay = bhash_tls13_server_replay_cache_new(2, (uintptr_t)generation);
    keyring = bhash_tls13_server_ticket_keyring_new_auto(5, 12);
    assert(replay && keyring);
    unsigned int initial_requests = ticket_entropy_requests;
    stateless = (struct mutual_tls_ticket){.keyring = keyring, .replay = replay, .early_limit = 4096,
                                          .post_auth_clock_offset = 6};
    post_auth_ticket = NULL;
    post_auth_handshake(ctx, &chain, seed, client_ca, client_leaf, NULL, client_key, NULL,
                        now, 1, 0, &stateless, NULL, &post_auth_ticket, NULL, NULL);
    assert(ticket_entropy_requests == initial_requests + 1);
    assert(post_auth_ticket && SSL_SESSION_get_ticket_lifetime_hint(post_auth_ticket) == 17);
    stateless.offered = post_auth_ticket;
    stateless.resumed_leaf = client_leaf;
    stateless.expect_early = 1;
    stateless.replay_first_flight = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, client_ca, NULL, NULL,
                                         now + 6, 0, 0, &stateless));
    fixed_clock = 0;
    clock_offset = 0;
    SSL_SESSION_free(post_auth_ticket);
    bhash_tls13_server_ticket_keyring_free(keyring);
    bhash_tls13_server_replay_cache_free(replay);
    puts("OpenSSL client post-authentication tickets after automatic rotation preserved identity and 0-RTT replay protection");
    X509_free(second);
    SSL_CTX_free(ctx);
    OPENSSL_free(der);
}

static void stateless_mutual_tls_checks(X509 *server_leaf, X509 *server_ca, const unsigned char seed[32],
                                       X509 *ca, X509 *leaf, EVP_PKEY *key, time_t now)
{
    unsigned char ticket_key[32], other_key[32], generation[32];
    random_bytes(ticket_key, sizeof(ticket_key));
    random_bytes(other_key, sizeof(other_key));
    random_bytes(generation, sizeof(generation));
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new(1, (uintptr_t)generation);
    random_bytes(generation, sizeof(generation));
    bhash_tls13_server_replay_cache restarted = bhash_tls13_server_replay_cache_new(1, (uintptr_t)generation);
    assert(replay && restarted);

    struct mutual_tls_ticket attempt = {.stateless_key = ticket_key, .replay = replay, .early_limit = 4096};
    SSL_SESSION *original = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                                now, 1, 0, &attempt);
    attempt.offered = original;
    attempt.resumed_leaf = leaf;
    attempt.expect_early = 1;
    attempt.replay_first_flight = 1;
    SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                   now + 1, 0, 0, &attempt);

    attempt.expect_early = 0;
    attempt.replay_first_flight = 0;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 1, 0, 0, &attempt));
    // A full cache does not evict the first ticket's unexpired replay marker.
    attempt.offered = replacement;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 1, 0, 0, &attempt));
    attempt.offered = original;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 1, 0, 0, &attempt));
    bhash_tls13_server_replay_cache_free(replay);

    // A fresh cache generation permits 1-RTT with an older ticket only.
    attempt.replay = restarted;
    SSL_SESSION *current = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                               now + 1, 0, 0, &attempt);
    attempt.offered = current;
    attempt.expect_early = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 1, 0, 0, &attempt));
    SSL_SESSION_free(current);
    bhash_tls13_server_replay_cache_free(restarted);

    attempt.offered = original;
    attempt.replay = 0;
    attempt.early_limit = 0;
    attempt.expect_early = 0;
    SSL_SESSION *one_rtt = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                               now + 1, 0, 0, &attempt);
    attempt.offered = one_rtt;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 1, 0, 0, &attempt));
    SSL_SESSION_free(one_rtt);

    attempt.resumed_leaf = NULL;
    attempt.offered = original;
    attempt.stateless_key = other_key;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 1, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    attempt.stateless_key = ticket_key;
    clock_offset = 181;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 181, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    clock_offset = 0;
    SSL_SESSION_free(replacement);
    SSL_SESSION_free(original);
    puts("OpenSSL client stateless mTLS tickets, 0-RTT identity, replay cache, expiry and key isolation passed");
}

static void stateless_ticket_rotation_checks(X509 *server_leaf, X509 *server_ca,
                                             const unsigned char seed[32], X509 *ca,
                                             X509 *leaf, EVP_PKEY *key, time_t now)
{
    unsigned char keys[2][32], generation[32];
    random_bytes(&keys[0][0], sizeof(keys));
    random_bytes(generation, sizeof(generation));
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
    bhash_tls13_server_ticket_keyring keyring = bhash_tls13_server_ticket_keyring_new((uintptr_t)keys[1], 1);
    assert(keyring && replay);

    struct mutual_tls_ticket attempt = {.stateless_key = keys[1], .replay = replay, .early_limit = 4096};
    SSL_SESSION *seen = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                             now, 1, 0, &attempt);
    SSL_SESSION *unused = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                               now, 1, 0, &attempt);
    attempt.offered = seen;
    attempt.resumed_leaf = leaf;
    attempt.expect_early = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now, 0, 0, &attempt));

    assert(bhash_tls13_server_ticket_keyring_set_keys(keyring, (uintptr_t)keys, 2) == 1);
    unsigned char duplicates[2][32];
    memcpy(duplicates[0], keys[1], 32);
    memcpy(duplicates[1], keys[1], 32);
    assert(bhash_tls13_server_ticket_keyring_set_keys(keyring, (uintptr_t)duplicates, 2) == 0);
    OPENSSL_cleanse(duplicates, sizeof(duplicates));
    attempt.stateless_key = NULL;
    attempt.keyring = keyring;
    attempt.expect_early = 0;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now, 0, 0, &attempt));

    attempt.offered = unused;
    attempt.expect_early = 1;
    attempt.replay_first_flight = 1;
    SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                     now, 0, 0, &attempt);
    assert(bhash_tls13_server_ticket_keyring_set_keys(keyring, (uintptr_t)keys[0], 1) == 1);
    attempt.offered = replacement;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now, 0, 0, &attempt));

    attempt.offered = unused;
    attempt.resumed_leaf = NULL;
    attempt.expect_early = 0;
    attempt.replay_first_flight = 0;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    SSL_SESSION_free(replacement);
    SSL_SESSION_free(unused);
    SSL_SESSION_free(seen);
    bhash_tls13_server_ticket_keyring_free(keyring);
    bhash_tls13_server_replay_cache_free(replay);
    OPENSSL_cleanse(keys, sizeof(keys));
    puts("OpenSSL client stateless ticket rotation, mTLS identity, replay rejection and key retirement passed");
}

static void automatic_ticket_rotation_checks(X509 *server_leaf, X509 *server_ca,
                                              const unsigned char seed[32], X509 *ca,
                                              X509 *leaf, EVP_PKEY *key, time_t now)
{
    fixed_clock = now;
    unsigned char generation[32];
    random_bytes(generation, sizeof(generation));
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
    assert(replay && !bhash_tls13_server_ticket_keyring_new_auto(5, 16));
    ticket_entropy_unavailable = 1;
    assert(!bhash_tls13_server_ticket_keyring_new_auto(5, 12));
    ticket_entropy_unavailable = 0;
    bhash_tls13_server_ticket_keyring keyring = bhash_tls13_server_ticket_keyring_new_auto(5, 12);
    assert(keyring && bhash_tls13_server_ticket_keyring_maintain(keyring) == 1);
    assert(!bhash_tls13_server_ticket_keyring_set_keys(keyring, (uintptr_t)generation, 1));
    unsigned int initial_requests = ticket_entropy_requests;

    struct mutual_tls_ticket attempt = {.keyring = keyring, .replay = replay, .early_limit = 4096};
    SSL_SESSION *seen = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                             now, 1, 0, &attempt);
    SSL_SESSION *unused = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                               now, 1, 0, &attempt);
    assert(SSL_SESSION_get_ticket_lifetime_hint(unused) <= 17);
    attempt.offered = seen;
    attempt.resumed_leaf = leaf;
    attempt.expect_early = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now, 0, 0, &attempt));
    assert(ticket_entropy_requests == initial_requests);

    clock_offset = 6;
    ticket_entropy_unavailable = 1;
    attempt.expect_early = 0;
    attempt.expect_no_ticket = 1;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                now + 6, 0, 0, &attempt) == NULL);
    assert(ticket_entropy_requests > initial_requests);
    initial_requests = ticket_entropy_requests;
    ticket_entropy_unavailable = 0;
    attempt.expect_no_ticket = 0;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 6, 0, 0, &attempt));
    assert(ticket_entropy_requests == initial_requests + 1);

    attempt.offered = unused;
    attempt.expect_early = 1;
    attempt.replay_first_flight = 1;
    SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                     now + 6, 0, 0, &attempt);
    assert(SSL_SESSION_get_ticket_lifetime_hint(replacement) > 12);

    clock_offset = 18;
    assert(bhash_tls13_server_ticket_keyring_maintain(keyring) == 1);
    attempt.offered = replacement;
    attempt.expect_early = 0;
    attempt.replay_first_flight = 0;
    attempt.early_limit = 0;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 18, 0, 0, &attempt));
    attempt.resumed_leaf = NULL;
    attempt.offered = unused;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 18, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    clock_offset = 6;
    assert(bhash_tls13_server_ticket_keyring_maintain(keyring) == 0);
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 6, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    clock_offset = 0;
    fixed_clock = 0;
    SSL_SESSION_free(replacement);
    SSL_SESSION_free(unused);
    SSL_SESSION_free(seen);
    bhash_tls13_server_ticket_keyring_free(keyring);
    bhash_tls13_server_replay_cache_free(replay);
    puts("OpenSSL client automatic ticket rotation, retirement, mTLS identity and 0-RTT replay protection passed");
}

struct ticket_store_file {
    int dir;
    int fail;
    unsigned int writes;
};

static int64_t commit_ticket_store(uintptr_t context, const unsigned char *snapshot, int64_t size)
{
    struct ticket_store_file *store = (struct ticket_store_file *)context;
    store->writes++;
    if (store->fail)
        return 0;
    int fd = openat(store->dir, "next", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return 0;
    int saved = write(fd, snapshot, (size_t)size) == size && fsync(fd) == 0;
    if (close(fd) != 0)
        saved = 0;
    if (saved && renameat(store->dir, "next", store->dir, "ring") == 0)
        return fsync(store->dir) == 0;
    unlinkat(store->dir, "next", 0);
    return 0;
}

static int64_t load_ticket_store(const struct ticket_store_file *store, unsigned char *snapshot,
                                 size_t capacity)
{
    int fd = openat(store->dir, "ring", O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t size = read(fd, snapshot, capacity);
    assert(size > 0 && (size_t)size < capacity && close(fd) == 0);
    return size;
}

static void persistent_ticket_restart_checks(X509 *server_leaf, X509 *server_ca,
                                             const unsigned char seed[32], X509 *ca,
                                             X509 *leaf, EVP_PKEY *key, time_t now)
{
    char directory[] = "/tmp/bhash-ticket-store-XXXXXX";
    assert(mkdtemp(directory));
    struct ticket_store_file store = {.dir = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC), .fail = 1};
    assert(store.dir >= 0);
    unsigned char wrapping_key[32], generation[32];
    random_bytes(wrapping_key, sizeof(wrapping_key));
    random_bytes(generation, sizeof(generation));
    const uintptr_t wrap = (uintptr_t)wrapping_key;
    const uintptr_t context = (uintptr_t)&store;
    fixed_clock = now;
    assert(!bhash_tls13_server_ticket_keyring_new_persistent(5, 12, wrap, 0, 0, commit_ticket_store, context));
    store.fail = 0;
    bhash_tls13_server_ticket_keyring ring = bhash_tls13_server_ticket_keyring_new_persistent(
        5, 12, wrap, 0, 0, commit_ticket_store, context);
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
    assert(ring && replay && store.writes == 2);
    struct mutual_tls_ticket attempt = {.keyring = ring, .replay = replay, .early_limit = 4096};
    SSL_SESSION *original = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key,
                                                 now, 1, 0, &attempt);
    attempt.offered = original;
    attempt.resumed_leaf = leaf;
    attempt.expect_early = 1;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now, 0, 0, &attempt));
    bhash_tls13_server_ticket_keyring_free(ring);
    bhash_tls13_server_replay_cache_free(replay);

    // Start a new process after releasing the producer's ring and replay cache.
    pid_t restarted = fork();
    assert(restarted >= 0);
    if (restarted == 0) {
        unsigned char saved[256], current[256];
        int64_t size = load_ticket_store(&store, saved, sizeof(saved));
        memcpy(current, saved, (size_t)size);
        current[size - 1] ^= 1;
        assert(!bhash_tls13_server_ticket_keyring_new_persistent(5, 12, wrap, (uintptr_t)current,
                                                               size, commit_ticket_store, context));
        assert(!bhash_tls13_server_ticket_keyring_new_persistent(6, 12, wrap, (uintptr_t)saved,
                                                               size, commit_ticket_store, context));
        clock_offset = 6;
        ring = bhash_tls13_server_ticket_keyring_new_persistent(
            5, 12, wrap, (uintptr_t)saved, size, commit_ticket_store, context);
        // Even reusing the application's generation cannot revive old 0-RTT.
        replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
        assert(ring && replay);
        attempt.keyring = ring;
        attempt.replay = replay;
        attempt.expect_early = 0;
        attempt.expect_no_ticket = 1;
        store.fail = 1;
        assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 6, 0,
                                    0, &attempt) == NULL);
        assert(store.writes == 3 && load_ticket_store(&store, current, sizeof(current)) == size);
        assert(memcmp(saved, current, (size_t)size) == 0);
        store.fail = 0;
        attempt.expect_no_ticket = 0;
        SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                        now + 6, 0, 0, &attempt);
        assert(store.writes == 4 && SSL_SESSION_get_ticket_lifetime_hint(replacement) == 17);
        assert(load_ticket_store(&store, current, sizeof(current)) == size);
        assert(memcmp(saved, current, (size_t)size) != 0);

        attempt.offered = replacement;
        attempt.expect_early = 1;
        attempt.replay_first_flight = 1;
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 6, 0, 0, &attempt));
        bhash_tls13_server_ticket_keyring_free(ring);
        bhash_tls13_server_replay_cache_free(replay);

        clock_offset = 18;
        ring = bhash_tls13_server_ticket_keyring_new_persistent(
            5, 12, wrap, (uintptr_t)current, size, commit_ticket_store, context);
        assert(ring && store.writes == 5); // Retirement commits during restore.
        replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
        assert(replay);
        attempt.keyring = ring;
        attempt.replay = replay;
        attempt.expect_early = 0;
        attempt.replay_first_flight = 0;
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 18, 0, 0, &attempt));
        attempt.offered = original;
        attempt.resumed_leaf = NULL;
        assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 18, 0,
                                    SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
        SSL_SESSION_free(replacement);
        bhash_tls13_server_ticket_keyring_free(ring);
        bhash_tls13_server_replay_cache_free(replay);
        _exit(0);
    }
    int status;
    assert(waitpid(restarted, &status, 0) == restarted && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(unlinkat(store.dir, "ring", 0) == 0 && close(store.dir) == 0 && rmdir(directory) == 0);
    fixed_clock = 0;
    SSL_SESSION_free(original);
    OPENSSL_cleanse(wrapping_key, sizeof(wrapping_key));
    puts("OpenSSL client persistent tickets across restart, mTLS identity, 0-RTT generation and durable rotation passed");
}

static void persistent_replay_restart_checks(X509 *server_leaf, X509 *server_ca,
                                             const unsigned char seed[32], X509 *ca,
                                             X509 *leaf, EVP_PKEY *key, time_t now)
{
    char key_directory[] = "/tmp/bhash-replay-keys-XXXXXX";
    char replay_directory[] = "/tmp/bhash-replay-state-XXXXXX";
    assert(mkdtemp(key_directory) && mkdtemp(replay_directory));
    struct ticket_store_file keys = {.dir = open(key_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    struct ticket_store_file claims = {.dir = open(replay_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    assert(keys.dir >= 0 && claims.dir >= 0);
    unsigned char key_wrap[32], replay_wrap[32];
    random_bytes(key_wrap, sizeof(key_wrap));
    random_bytes(replay_wrap, sizeof(replay_wrap));
    const uintptr_t key_context = (uintptr_t)&keys;
    const uintptr_t replay_context = (uintptr_t)&claims;
    fixed_clock = now;
    bhash_tls13_server_ticket_keyring ring = bhash_tls13_server_ticket_keyring_new_persistent(
        5, 12, (uintptr_t)key_wrap, 0, 0, commit_ticket_store, key_context);
    bhash_tls13_server_replay_cache replay = bhash_tls13_server_replay_cache_new_persistent(
        3, (uintptr_t)replay_wrap, 0, 0, commit_ticket_store, replay_context);
    assert(ring && replay && keys.writes == 1 && claims.writes == 1);
    struct mutual_tls_ticket attempt = {.keyring = ring, .replay = replay, .early_limit = 4096};
    SSL_SESSION *seen = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key, now, 1, 0, &attempt);
    SSL_SESSION *unused = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key, now, 1, 0, &attempt);
    SSL_SESSION *retry = mutual_tls_handshake(server_leaf, server_ca, seed, ca, leaf, key, now, 1, 0, &attempt);
    struct captured_early_flight first_flight = {0};
    attempt.offered = seen;
    attempt.resumed_leaf = leaf;
    attempt.expect_early = 1;
    attempt.capture = &first_flight;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now, 0, 0, &attempt));
    assert(claims.writes == 2);
    bhash_tls13_server_ticket_keyring_free(ring);
    bhash_tls13_server_replay_cache_free(replay);

    pid_t restarted = fork();
    assert(restarted >= 0);
    if (restarted == 0) {
        unsigned char key_snapshot[256], saved[256], current[256];
        int64_t key_size = load_ticket_store(&keys, key_snapshot, sizeof(key_snapshot));
        int64_t size = load_ticket_store(&claims, saved, sizeof(saved));
        memcpy(current, saved, (size_t)size);
        current[size - 1] ^= 1;
        assert(!bhash_tls13_server_replay_cache_new_persistent(
            3, (uintptr_t)replay_wrap, (uintptr_t)current, size, commit_ticket_store, replay_context));
        clock_offset = 6;
        ring = bhash_tls13_server_ticket_keyring_new_persistent(
            5, 12, (uintptr_t)key_wrap, (uintptr_t)key_snapshot, key_size, commit_ticket_store, key_context);
        replay = bhash_tls13_server_replay_cache_new_persistent(
            3, (uintptr_t)replay_wrap, (uintptr_t)saved, size, commit_ticket_store, replay_context);
        assert(ring && replay);
        attempt.keyring = ring;
        attempt.replay = replay;
        attempt.capture = NULL;
        attempt.expect_early = 0;
        unsigned char *leaf_der = NULL, *ca_der = NULL;
        int leaf_length = i2d_X509(server_leaf, &leaf_der);
        int ca_length = i2d_X509(ca, &ca_der);
        assert(leaf_length > 0 && ca_length > 0);
        const bhash_tls13_der_certificate chain = {(uintptr_t)leaf_der, leaf_length};
        reject_mutual_tls_replay(&chain, seed, ca_der, ca_length, now + 6, &attempt,
                                  first_flight.data, first_flight.length);
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 6, 0, 0, &attempt));
        assert(claims.writes == 2 && keys.writes == 2);

        struct captured_early_flight second_flight = {0};
        attempt.offered = unused;
        attempt.capture = &second_flight;
        attempt.expect_early = 1;
        SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                        now + 6, 0, 0, &attempt);
        assert(claims.writes == 3 && load_ticket_store(&claims, saved, sizeof(saved)) == size);
        attempt.capture = NULL;
        attempt.offered = retry;
        attempt.expect_early = 0;
        claims.fail = 1;
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 6, 0, 0, &attempt));
        assert(claims.writes == 4 && load_ticket_store(&claims, current, sizeof(current)) == size);
        assert(memcmp(saved, current, (size_t)size) == 0);
        claims.fail = 0;
        attempt.expect_early = 1;
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 6, 0, 0, &attempt));
        assert(claims.writes == 5 && load_ticket_store(&claims, current, sizeof(current)) == size);

        bhash_tls13_server_replay_cache_free(replay);
        replay = bhash_tls13_server_replay_cache_new_persistent(
            3, (uintptr_t)replay_wrap, (uintptr_t)current, size, commit_ticket_store, replay_context);
        assert(replay);
        attempt.replay = replay;
        attempt.offered = replacement;
        attempt.expect_early = 0;
        reject_mutual_tls_replay(&chain, seed, ca_der, ca_length, now + 6, &attempt,
                                  second_flight.data, second_flight.length);
        SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                             now + 6, 0, 0, &attempt));
        assert(claims.writes == 5);
        OPENSSL_free(second_flight.data);
        OPENSSL_free(leaf_der);
        OPENSSL_free(ca_der);
        SSL_SESSION_free(replacement);
        bhash_tls13_server_ticket_keyring_free(ring);
        bhash_tls13_server_replay_cache_free(replay);
        _exit(0);
    }
    int status;
    assert(waitpid(restarted, &status, 0) == restarted && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(unlinkat(keys.dir, "ring", 0) == 0 && close(keys.dir) == 0 && rmdir(key_directory) == 0);
    assert(unlinkat(claims.dir, "ring", 0) == 0 && close(claims.dir) == 0 && rmdir(replay_directory) == 0);
    fixed_clock = 0;
    SSL_SESSION_free(seen);
    SSL_SESSION_free(unused);
    SSL_SESSION_free(retry);
    OPENSSL_free(first_flight.data);
    OPENSSL_cleanse(key_wrap, sizeof(key_wrap));
    OPENSSL_cleanse(replay_wrap, sizeof(replay_wrap));
    puts("OpenSSL client unused mTLS 0-RTT tickets, exact replay rejection and commit failures across restart passed");
}

static void mutual_tls_checks(X509 *server_leaf, X509 *server_ca, X509 *foreign_ca,
                              EVP_PKEY *foreign_key, const unsigned char seed[32], time_t now,
                              bhash_tls13_server_sessions cache, SSL_SESSION *offered)
{
    EVP_PKEY *ca_key = rsa_key(2048), *key = rsa_key(2048);
    assert(ca_key && key);
    X509 *ca = make_cert(ca_key, NULL, ca_key, 30, now - 7200, now + 7200, NULL, NULL);
    X509 *good = make_cert(key, ca, ca_key, 31, now - 600, now + 600, NULL, "clientAuth");
    X509 *foreign = make_cert(key, foreign_ca, foreign_key, 32, now - 600, now + 600, NULL, "clientAuth");
    X509 *server_only = make_cert(key, ca, ca_key, 33, now - 600, now + 600, NULL, "serverAuth");
    X509 *no_eku = make_cert(key, ca, ca_key, 34, now - 600, now + 600, NULL, NULL);
    X509 *bad_usage = make_cert(key, ca, ca_key, 35, now - 600, now + 600, NULL, "clientAuth");
    replace_extension(bad_usage, ca, NID_key_usage, "critical,keyEncipherment");
    assert(X509_sign(bad_usage, ca_key, EVP_sha256()) > 0);
    mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key, now, 0, 0, NULL);
    mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key, now, 1, 0, NULL);
    mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now, 0,
                         SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, NULL);
    mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key, now + 601, 0,
                         SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL);
    X509 *invalid[] = {foreign, server_only, no_eku, bad_usage};
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++)
        mutual_tls_handshake(server_leaf, server_ca, seed, ca, invalid[i], key, now, 0,
                             SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL);

    struct mutual_tls_ticket attempt = {.cache = cache, .offered = offered};
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key,
                                         now, 0, 0, &attempt));

    // A deliberately short certificate lifetime should cap the ticket even
    // when the cache lifetime extends beyond it.
    bhash_tls13_server_sessions authenticated_cache = bhash_tls13_server_sessions_new(8, 3600);
    assert(authenticated_cache);
    attempt = (struct mutual_tls_ticket){.cache = authenticated_cache};
    SSL_SESSION *original = mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key,
                                                 now, 1, 0, &attempt);
    assert(SSL_SESSION_get_ticket_lifetime_hint(original) <= 600);

    attempt.offered = original;
    SSL_SESSION *different_ca = mutual_tls_handshake(server_leaf, server_ca, seed, foreign_ca,
                                                     foreign, key, now, 0, 0, &attempt);
    SSL_SESSION_free(different_ca);

    attempt.resumed_leaf = good;
    SSL_SESSION *replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                    now + 1, 0, 0, &attempt);
    assert(SSL_SESSION_get_ticket_lifetime_hint(replacement) <= SSL_SESSION_get_ticket_lifetime_hint(original));

    attempt.resumed_leaf = NULL;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 1, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);

    attempt.offered = replacement;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 601, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    attempt.resumed_leaf = good;
    SSL_SESSION *renewed = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                                now + 1, 0, 0, &attempt);
    SSL_SESSION_free(renewed);
    SSL_SESSION_free(replacement);
    SSL_SESSION_free(original);

    attempt = (struct mutual_tls_ticket){.cache = authenticated_cache, .early_limit = 4096};
    original = mutual_tls_handshake(server_leaf, server_ca, seed, ca, good, key,
                                    now, 1, 0, &attempt);
    attempt.offered = original;
    different_ca = mutual_tls_handshake(server_leaf, server_ca, seed, foreign_ca, foreign, key,
                                        now, 0, 0, &attempt);
    SSL_SESSION_free(different_ca);
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 601, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);

    attempt.resumed_leaf = good;
    attempt.expect_early = 1;
    attempt.replay_first_flight = 1;
    replacement = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                        now + 1, 0, 0, &attempt);
    attempt.replay_first_flight = 0;
    attempt.expect_early = 0;
    attempt.resumed_leaf = NULL;
    assert(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL, now + 1, 0,
                                SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED, &attempt) == NULL);
    SSL_SESSION_free(original);

    attempt.offered = replacement;
    attempt.resumed_leaf = good;
    attempt.expect_early = 1;
    renewed = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                    now + 1, 0, 0, &attempt);
    SSL_SESSION_free(replacement);
    attempt.offered = renewed;
    attempt.expect_early = 0;
    clock_offset = 12;
    SSL_SESSION *fresh = mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                              now + 13, 0, 0, &attempt);
    SSL_SESSION_free(renewed);

    attempt.offered = fresh;
    attempt.early_limit = 0;
    SSL_SESSION_free(mutual_tls_handshake(server_leaf, server_ca, seed, ca, NULL, NULL,
                                         now + 13, 0, 0, &attempt));
    clock_offset = 0;
    SSL_SESSION_free(fresh);

    bhash_tls13_server_sessions_free(authenticated_cache);
    stateless_mutual_tls_checks(server_leaf, server_ca, seed, ca, good, key, now);
    stateless_ticket_rotation_checks(server_leaf, server_ca, seed, ca, good, key, now);
    automatic_ticket_rotation_checks(server_leaf, server_ca, seed, ca, good, key, now);
    persistent_ticket_restart_checks(server_leaf, server_ca, seed, ca, good, key, now);
    persistent_replay_restart_checks(server_leaf, server_ca, seed, ca, good, key, now);
    post_auth_checks(server_leaf, server_ca, seed, ca, ca_key, good, foreign_ca, foreign, key, now);
    X509_free(bad_usage);
    X509_free(no_eku);
    X509_free(server_only);
    X509_free(foreign);
    X509_free(good);
    X509_free(ca);
    EVP_PKEY_free(key);
    EVP_PKEY_free(ca_key);
}

static int posix_loopback_listener(struct sockaddr_in *address)
{
    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(listener >= 0);
    *address = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(listener, (const struct sockaddr *)address, sizeof(*address)) == 0);
    assert(listen(listener, 1) == 0);
    assert(!bhash_bio_new_tcp(listener, 1) && fcntl(listener, F_GETFD) >= 0);
    socklen_t length = sizeof(*address);
    assert(getsockname(listener, (struct sockaddr *)address, &length) == 0);
    return listener;
}

static void loopback_timeouts(const int pair[2])
{
    const struct timeval timeout = {.tv_sec = 10};
    for (size_t i = 0; i < 2; i++) {
        assert(setsockopt(pair[i], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        assert(setsockopt(pair[i], SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    }
}

static void loopback_pair(int pair[2])
{
    struct sockaddr_in address;
    int listener = posix_loopback_listener(&address);
    pair[0] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(pair[0] >= 0 && connect(pair[0], (const struct sockaddr *)&address, sizeof(address)) == 0);
    pair[1] = accept(listener, NULL, NULL);
    assert(pair[1] >= 0 && close(listener) == 0);
    loopback_timeouts(pair);
}

static void tcp_bio_checks(void)
{
    int pair[2];
    loopback_pair(pair);
    bhash_bio borrowed = bhash_bio_new_tcp(pair[0], 0);
    bhash_bio owned = bhash_bio_new_tcp(pair[1], 1);
    assert(borrowed && owned && bhash_bio_pending(owned) == 0);
    assert(bhash_bio_reset(owned) == 0 && bhash_bio_set_eof(owned, -7) == 0);
    assert(bhash_bio_read(owned, 0, 0) == 0 && bhash_bio_write(owned, 0, 0) == 0);
    unsigned char payload[] = {0x00, 0x81, 0xff}, result[sizeof(payload)];
    assert(bhash_bio_write(borrowed, (uintptr_t)payload, sizeof(payload)) == sizeof(payload));
    struct pollfd ready = {.fd = pair[1], .events = POLLIN};
    assert(poll(&ready, 1, 1000) == 1);
    assert(bhash_bio_pending(owned) > 0);
    size_t offset = 0;
    while (offset < sizeof(result)) {
        int64_t count = bhash_bio_read(owned, (uintptr_t)(result + offset), sizeof(result) - offset);
        assert(count > 0);
        offset += (size_t)count;
    }
    assert(memcmp(result, payload, sizeof(result)) == 0 && bhash_bio_pending(owned) == 0);
    assert(shutdown(pair[0], SHUT_WR) == 0);
    assert(bhash_bio_read(owned, (uintptr_t)result, 1) == 0);
    assert(bhash_bio_write(borrowed, (uintptr_t)payload, 1) == -1);
    bhash_bio_free(borrowed);
    assert(fcntl(pair[0], F_GETFD) >= 0 && close(pair[0]) == 0);
    bhash_bio_free(owned);
    assert(fcntl(pair[1], F_GETFD) == -1 && errno == EBADF);
}

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    assert(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
}

static void tcp_nonblocking_bio_checks(void)
{
    int pair[2];
    loopback_pair(pair);
    set_nonblocking(pair[0]);
    const int buffer_size = 4096;
    assert(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &buffer_size, sizeof(buffer_size)) == 0);
    assert(setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size)) == 0);
    bhash_bio tcp = bhash_bio_new_tcp(pair[0], 1);
    unsigned char data[4096] = {0};
    assert(tcp && bhash_bio_read(tcp, (uintptr_t)data, 1) == BHASH_BIO_WANT_READ);
    int64_t result = 0;
    for (int i = 0; i < 1024 && result >= 0; i++)
        result = bhash_bio_write(tcp, (uintptr_t)data, sizeof(data));
    assert(result == BHASH_BIO_WANT_WRITE);
    bhash_bio_free(tcp);
    assert(close(pair[1]) == 0);
}

static int wait_for_tcp(int fd, int64_t result, unsigned int *wants)
{
    if (result != BHASH_TLS13_WANT_READ && result != BHASH_TLS13_WANT_WRITE)
        return 0;
    short events = result == BHASH_TLS13_WANT_READ ? POLLIN : POLLOUT;
    *wants |= result == BHASH_TLS13_WANT_READ ? 1u : 2u;
    struct pollfd ready = {.fd = fd, .events = events};
    int polled;
    do {
        polled = poll(&ready, 1, 10000);
    } while (polled < 0 && errno == EINTR);
    assert(polled == 1 && (ready.revents & (events | POLLHUP | POLLERR)) != 0);
    return 1;
}

static void assert_nonblocking_tcp_fd(int64_t fd)
{
    assert(fd >= 0);
    int flags = fcntl((int)fd, F_GETFL);
    int descriptor_flags = fcntl((int)fd, F_GETFD);
    assert(flags >= 0 && (flags & O_NONBLOCK) != 0);
    assert(descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC) != 0);
}

static int finish_tcp_connect(int64_t fd, int64_t result)
{
    unsigned int wants = 0;
    while (wait_for_tcp((int)fd, result, &wants))
        result = bhash_tcp_connect_finish(fd);
    return (int)result;
}

static void bhash_loopback_pair(int pair[2], int bhash_server)
{
    bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    if (bhash_server) {
        int64_t listener = bhash_tcp_listen(&endpoint, 8);
        assert_nonblocking_tcp_fd(listener);
        assert(bhash_tcp_accept(listener) == BHASH_TCP_WANT_READ);
        int64_t port = bhash_tcp_local_port(listener);
        assert(port > 0 && port <= UINT16_MAX);
        struct sockaddr_in address = {
            .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)port)
        };
        pair[0] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        assert(pair[0] >= 0 && connect(pair[0], (const struct sockaddr *)&address, sizeof(address)) == 0);
        unsigned int wants = 0;
        int64_t accepted;
        do {
            accepted = bhash_tcp_accept(listener);
        } while (wait_for_tcp((int)listener, accepted, &wants));
        assert_nonblocking_tcp_fd(accepted);
        pair[1] = (int)accepted;
        assert(bhash_tcp_close(listener) == 1);
    } else {
        struct sockaddr_in address;
        int listener = posix_loopback_listener(&address);
        assert(bhash_tcp_accept(listener) == -1);
        endpoint.port = ntohs(address.sin_port);
        int64_t client;
        int64_t result = bhash_tcp_connect(&endpoint, &client);
        assert(result == 1 || result == BHASH_TCP_WANT_WRITE);
        assert_nonblocking_tcp_fd(client);
#ifdef BHASH_TEST_WRAP_SYSCALL
        if (result == BHASH_TCP_WANT_WRITE) {
            connect_poll_pending_once = 1;
            assert(bhash_tcp_connect_finish(client) == BHASH_TCP_WANT_WRITE);
            assert(!connect_poll_pending_once);
        }
#endif
        assert(finish_tcp_connect(client, result) == 1);
        pair[0] = (int)client;
        pair[1] = accept(listener, NULL, NULL);
        assert(pair[1] >= 0 && close(listener) == 0);
    }
    loopback_timeouts(pair);
}

static void tcp_connect_failure_checks(void)
{
    bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    int64_t client = 0;
    assert(bhash_tcp_connect(&endpoint, &client) == -1 && client == -1);
    assert(bhash_tcp_listen(&endpoint, 0) == -1);
    assert(bhash_tcp_connect_finish(-1) == -1 && bhash_tcp_accept(-1) == -1);
    int reserved = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(reserved >= 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(reserved, (const struct sockaddr *)&address, sizeof(address)) == 0);
    int64_t port = bhash_tcp_local_port(reserved);
    assert(port > 0 && port <= UINT16_MAX);
    endpoint.port = (uint16_t)port;
    int64_t result = bhash_tcp_connect(&endpoint, &client);
    if (result == BHASH_TCP_WANT_WRITE) {
        assert(finish_tcp_connect(client, result) == -1);
        assert(bhash_tcp_close(client) == 1);
    } else {
        assert(result == -1 && client == -1);
    }
    assert(close(reserved) == 0);
}

static void tcp_ipv6_checks(void)
{
    const struct sockaddr_in6 address = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    int probe = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (probe < 0) {
        assert(errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT);
        return;
    }
    if (bind(probe, (const struct sockaddr *)&address, sizeof(address)) != 0) {
        assert(errno == EADDRNOTAVAIL && close(probe) == 0);
        return;
    }
    assert(close(probe) == 0);
    bhash_tcp_endpoint endpoint = {.address = {[15] = 1}, .family = BHASH_TCP_IPV6};
    int64_t listener = bhash_tcp_listen(&endpoint, 8);
    assert_nonblocking_tcp_fd(listener);
    int64_t port = bhash_tcp_local_port(listener);
    assert(port > 0 && port <= UINT16_MAX);
    endpoint.port = (uint16_t)port;
    int64_t client;
    int64_t result = bhash_tcp_connect(&endpoint, &client);
    assert(result == 1 || result == BHASH_TCP_WANT_WRITE);
    assert_nonblocking_tcp_fd(client);
    assert(finish_tcp_connect(client, result) == 1);
    unsigned int wants = 0;
    int64_t accepted;
    do {
        accepted = bhash_tcp_accept(listener);
    } while (wait_for_tcp((int)listener, accepted, &wants));
    assert_nonblocking_tcp_fd(accepted);
    bhash_bio bio = bhash_bio_new_tcp(accepted, 1);
    assert(bio);
    bhash_bio_free(bio);
    assert(bhash_tcp_close(client) == 1 && bhash_tcp_close(listener) == 1);
    puts("Nonblocking IPv6 loopback connect, listen, and accept passed");
}

static SSL_CTX *loopback_context(X509 *leaf, X509 *anchor, EVP_PKEY *key, int bhash_server)
{
    SSL_CTX *ctx = SSL_CTX_new(bhash_server ? TLS_client_method() : TLS_server_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    if (bhash_server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), anchor) == 1);
    } else {
        assert(SSL_CTX_use_certificate(ctx, leaf) == 1 && SSL_CTX_use_PrivateKey(ctx, key) == 1);
    }
    return ctx;
}

static void openssl_loopback_echo(SSL_CTX *ctx, int peer, int bhash_server, int truncate,
                                  const unsigned char *payload, size_t length)
{
    SSL *ssl = SSL_new(ctx);
    assert(ssl && SSL_set_fd(ssl, peer) == 1);
    if (bhash_server) {
        assert(SSL_set1_host(ssl, "server.example.test") == 1);
        assert(SSL_set_tlsext_host_name(ssl, "server.example.test") == 1);
    }
    int connected = bhash_server ? SSL_connect(ssl) : SSL_accept(ssl);
    if (connected != 1)
        ERR_print_errors_fp(stderr);
    assert(connected == 1 && SSL_version(ssl) == TLS1_3_VERSION);
    unsigned char *received = malloc(length);
    assert(received);
    for (size_t offset = 0; offset < length;) {
        size_t count = 0;
        assert(SSL_read_ex(ssl, received + offset, length - offset, &count) == 1 && count > 0);
        offset += count;
    }
    assert(memcmp(received, payload, length) == 0);
    size_t sent = 0;
    assert(SSL_write_ex(ssl, received, length, &sent) == 1 && sent == length);
    if (truncate) {
        const unsigned char incomplete_header[] = {23, 3};
        assert(send(peer, incomplete_header, sizeof(incomplete_header), 0) == sizeof(incomplete_header));
    } else {
        unsigned char byte;
        int result = SSL_read(ssl, &byte, 1);
        assert(result == 0 && SSL_get_error(ssl, result) == SSL_ERROR_ZERO_RETURN);
        assert(SSL_shutdown(ssl) == 1);
    }
    free(received);
    SSL_free(ssl);
    assert(close(peer) == 0);
}

static bhash_tls13 loopback_connection(X509 *leaf, X509 *anchor, const unsigned char seed[32],
                                       time_t now, int bhash_server, bhash_bio socket_bio)
{
    unsigned char entropy[64], *der = NULL;
    random_bytes(entropy, sizeof(entropy));
    int der_size = i2d_X509(bhash_server ? leaf : anchor, &der);
    assert(der_size > 0);
    const bhash_tls13_der_certificate chain = {(uintptr_t)der, der_size};
    const char host[] = "server.example.test";
    bhash_tls13 tls = bhash_server
        ? bhash_tls13_server_new_x509((uintptr_t)&chain, 1, (uintptr_t)seed, (uintptr_t)entropy,
                                      socket_bio, socket_bio)
        : bhash_tls13_new_x509((uintptr_t)der, der_size, (uintptr_t)host, sizeof(host) - 1,
                               now, (uintptr_t)entropy, socket_bio, socket_bio);
    OPENSSL_free(der);
    OPENSSL_cleanse(entropy, sizeof(entropy));
    assert(tls);
    return tls;
}

static unsigned int loopback_tls_round(X509 *leaf, X509 *anchor, EVP_PKEY *key,
                                       const unsigned char seed[32], time_t now, int bhash_server,
                                       int truncate, int nonblocking)
{
    int pair[2];
    if (nonblocking)
        bhash_loopback_pair(pair, bhash_server);
    else
        loopback_pair(pair);
    const int local = pair[bhash_server], peer = pair[!bhash_server];
    SSL_CTX *ctx = loopback_context(leaf, anchor, key, bhash_server);
    unsigned char payload[40000], received[sizeof(payload)];
    random_bytes(payload, sizeof(payload));
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        assert(close(local) == 0);
        openssl_loopback_echo(ctx, peer, bhash_server, truncate, payload, sizeof(payload));
        _exit(0);
    }

    assert(close(peer) == 0);
    bhash_bio socket_bio = bhash_bio_new_tcp(local, 1);
    assert(socket_bio);
    bhash_tls13 tls = loopback_connection(leaf, anchor, seed, now, bhash_server, socket_bio);
    unsigned int wants = 0;
    int64_t result;
    do {
        result = bhash_tls13_step(tls);
    } while (wait_for_tcp(local, result, &wants));
    assert(result == 1);
    for (size_t offset = 0; offset < sizeof(payload);) {
        int64_t count = bhash_tls13_write(tls, (uintptr_t)(payload + offset), sizeof(payload) - offset);
        if (wait_for_tcp(local, count, &wants))
            continue;
        assert(count > 0);
        offset += (size_t)count;
    }
    do {
        result = bhash_bio_flush(socket_bio);
    } while (wait_for_tcp(local, result, &wants));
    assert(result == 1);
    for (size_t offset = 0; offset < sizeof(received);) {
        int64_t count = bhash_tls13_read(tls, (uintptr_t)(received + offset), sizeof(received) - offset);
        if (wait_for_tcp(local, count, &wants))
            continue;
        assert(count > 0);
        offset += (size_t)count;
    }
    assert(memcmp(received, payload, sizeof(payload)) == 0);
    if (!truncate) {
        do {
            result = bhash_tls13_shutdown(tls);
        } while (wait_for_tcp(local, result, &wants));
        assert(result == 1);
    }
    do {
        result = bhash_tls13_read(tls, (uintptr_t)received, 1);
    } while (wait_for_tcp(local, result, &wants));
    assert(result == (truncate ? BHASH_TLS13_ERROR : BHASH_TLS13_CLOSED));
    bhash_tls13_free(tls);
    bhash_bio_free(socket_bio);
    SSL_CTX_free(ctx);
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return wants;
}

enum loopback_stage { LOOP_HANDSHAKE, LOOP_SEND, LOOP_RECEIVE, LOOP_DRAIN, LOOP_DONE };

struct epoll_peer {
    bhash_tls13 tls;
    bhash_bio bio;
    int fd;
    pid_t child;
    uint64_t token;
    enum loopback_stage stage;
    size_t sent;
    size_t received;
    unsigned char payload[20000];
    unsigned char response[20000];
};

static void drive_epoll_peer(bhash_epoll loop, struct epoll_peer *peer)
{
    for (;;) {
        int64_t result;
        switch (peer->stage) {
        case LOOP_HANDSHAKE:
            result = bhash_tls13_epoll_step(loop, peer->tls, peer->token);
            if (result == BHASH_TLS13_WANT_READ || result == BHASH_TLS13_WANT_WRITE)
                return;
            assert(result == 1);
            peer->stage = LOOP_SEND;
            continue;
        case LOOP_SEND:
            result = bhash_tls13_write(peer->tls, (uintptr_t)(peer->payload + peer->sent),
                                       sizeof(peer->payload) - peer->sent);
            if (result > 0) {
                peer->sent += (size_t)result;
                if (peer->sent == sizeof(peer->payload))
                    peer->stage = LOOP_RECEIVE;
                continue;
            }
            break;
        case LOOP_RECEIVE:
            result = bhash_tls13_read(peer->tls, (uintptr_t)(peer->response + peer->received),
                                      sizeof(peer->response) - peer->received);
            if (result > 0) {
                peer->received += (size_t)result;
                if (peer->received == sizeof(peer->response)) {
                    assert(memcmp(peer->response, peer->payload, sizeof(peer->payload)) == 0);
                    assert(bhash_tls13_epoll_drain(loop, peer->tls, 10000) == 1);
                    peer->stage = LOOP_DRAIN;
                }
                continue;
            }
            break;
        case LOOP_DRAIN:
            result = bhash_tls13_epoll_step(loop, peer->tls, peer->token);
            if (result == BHASH_TLS13_WANT_READ || result == BHASH_TLS13_WANT_WRITE)
                return;
            assert(result == BHASH_TLS13_CLOSED);
            bhash_tls13_free(peer->tls);
            bhash_bio_free(peer->bio);
            peer->stage = LOOP_DONE;
            return;
        default:
            assert(0);
            return;
        }
        assert(result == BHASH_TLS13_WANT_READ || result == BHASH_TLS13_WANT_WRITE);
        assert(bhash_tls13_epoll_ctl(loop, BHASH_EPOLL_MODIFY, peer->tls, result,
                                    BHASH_EPOLL_READ, peer->token) == 1);
        return;
    }
}

static void epoll_loopback_checks(X509 *server_leaf, X509 *peer_leaf, X509 *anchor,
                                   EVP_PKEY *peer_key, const unsigned char seed[32], time_t now)
{
    enum { peers = 4 };
    const uint64_t token_base = UINT64_C(0x8000000000000100);
    struct epoll_peer connections[peers] = {0};
    SSL_CTX *contexts[2] = {loopback_context(peer_leaf, anchor, peer_key, 0),
                            loopback_context(NULL, anchor, NULL, 1)};
    int gate[2];
    assert(pipe(gate) == 0);
    bhash_epoll loop = bhash_epoll_new(2);
    assert(loop);
    for (int i = 0; i < peers; i++) {
        int bhash_server = i % 2;
        int pair[2];
        bhash_loopback_pair(pair, bhash_server);
        struct epoll_peer *connection = &connections[i];
        int peer = pair[!bhash_server];
        connection->fd = pair[bhash_server];
        connection->token = token_base + (uint64_t)i;
        random_bytes(connection->payload, sizeof(connection->payload));
        connection->child = fork();
        assert(connection->child >= 0);
        if (connection->child == 0) {
            bhash_epoll_free(loop);
            for (int j = 0; j <= i; j++)
                assert(close(connections[j].fd) == 0);
            assert(close(gate[1]) == 0);
            if (i == 0) {
                unsigned char signal_byte;
                assert(read(gate[0], &signal_byte, 1) == 1);
            }
            assert(close(gate[0]) == 0);
            openssl_loopback_echo(contexts[bhash_server], peer, bhash_server, 0,
                                  connection->payload, sizeof(connection->payload));
            _exit(0);
        }
        assert(close(peer) == 0);
        connection->bio = bhash_bio_new_tcp(connection->fd, 1);
        assert(connection->bio);
        connection->tls = loopback_connection(server_leaf, anchor, seed, now, bhash_server, connection->bio);
        assert(bhash_tls13_epoll_add_timed(loop, connection->tls, BHASH_EPOLL_READ,
                                         connection->token, 10000, 10000) == 1);
    }
    assert(bhash_epoll_tls_pending(loop) == peers);
    assert(close(gate[0]) == 0);
    int completed = 0;
    for (int batches = 0; completed < peers; batches++) {
        assert(batches < 10000);
        bhash_epoll_event events[2];
        int64_t count = bhash_epoll_wait(loop, events, 2, 10000);
        if (count == BHASH_EPOLL_INTERRUPTED)
            continue;
        assert(count > 0 && count <= 2);
        for (int64_t i = 0; i < count; i++) {
            uint64_t index = events[i].token - token_base;
            assert(index < peers && events[i].events != 0);
            struct epoll_peer *peer = &connections[index];
            assert(peer->stage != LOOP_DONE);
            drive_epoll_peer(loop, peer);
            if (peer->stage == LOOP_DONE && completed++ == 0) {
                // The first connection cannot proceed until another has finished.
                assert(index != 0 && write(gate[1], "x", 1) == 1 && close(gate[1]) == 0);
            }
        }
    }
    for (int i = 0; i < peers; i++) {
        int status;
        assert(waitpid(connections[i].child, &status, 0) == connections[i].child &&
               WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    assert(bhash_epoll_tls_pending(loop) == 0);
    bhash_epoll_free(loop);
    SSL_CTX_free(contexts[0]);
    SSL_CTX_free(contexts[1]);
    puts("epoll multiplexed four OpenSSL TLS 1.3 loopback connections with both Bhash roles and a stalled peer");
}

#ifdef BHASH_TEST_WRAP_SYSCALL
static void epoll_drain_loopback_checks(X509 *peer_leaf, X509 *anchor, EVP_PKEY *peer_key,
                                        const unsigned char seed[32], time_t now)
{
    enum { orderly, abrupt, silent, peers };
    const uint64_t token_base = 700;
    struct epoll_peer connections[peers] = {0};
    SSL_CTX *ctx = loopback_context(peer_leaf, anchor, peer_key, 0);
    const bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    int64_t listener = bhash_tcp_listen(&endpoint, 8);
    int gate[2];
    assert(listener >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, gate) == 0);
    bhash_epoll loop = bhash_epoll_new(peers);
    assert(loop && bhash_epoll_ctl(loop, BHASH_EPOLL_ADD, listener, BHASH_EPOLL_READ, 999) == 1);
    epoll_test_clock = 1000;
    for (int i = 0; i < peers; i++) {
        int pair[2];
        bhash_loopback_pair(pair, 0);
        struct epoll_peer *peer = &connections[i];
        peer->fd = pair[0];
        peer->token = token_base + (uint64_t)i;
        random_bytes(peer->payload, 500);
        peer->child = fork();
        assert(peer->child >= 0);
        if (peer->child == 0) {
            bhash_epoll_free(loop);
            assert(bhash_tcp_close(listener) == 1 && close(gate[0]) == 0);
            for (int j = 0; j <= i; j++)
                assert(close(connections[j].fd) == 0);
            SSL *ssl = SSL_new(ctx);
            assert(ssl && SSL_set_fd(ssl, pair[1]) == 1 && SSL_accept(ssl) == 1);
            unsigned char received[500], byte = 'd';
            for (size_t offset = 0; offset < sizeof(received);) {
                int count = SSL_read(ssl, received + offset, (int)(sizeof(received) - offset));
                assert(count > 0);
                offset += (size_t)count;
            }
            assert(memcmp(received, peer->payload, sizeof(received)) == 0);
            if (i == orderly)
                assert(SSL_write(ssl, &byte, 1) == 1);
            int result = SSL_read(ssl, &byte, 1);
            assert(result == 0 && SSL_get_error(ssl, result) == SSL_ERROR_ZERO_RETURN);
            if (i == orderly)
                assert(SSL_shutdown(ssl) == 1);
            if (i == silent)
                assert(write(gate[1], "d", 1) == 1 && read(gate[1], &byte, 1) == 1);
            SSL_free(ssl);
            assert(close(pair[1]) == 0 && close(gate[1]) == 0);
            _exit(0);
        }
        assert(close(pair[1]) == 0);
        peer->bio = bhash_bio_new_tcp(peer->fd, 1);
        assert(peer->bio);
        peer->tls = loopback_connection(NULL, anchor, seed, now, 0, peer->bio);
        assert(bhash_tls13_epoll_ctl(loop, BHASH_EPOLL_ADD, peer->tls, 0, BHASH_EPOLL_READ, peer->token) == 1);
        unsigned int wants = 0;
        int64_t result;
        do {
            result = bhash_tls13_epoll_step(loop, peer->tls, peer->token);
        } while (wait_for_tcp(peer->fd, result, &wants));
        assert(result == 1);
        blocked_send_fd = peer->fd;
        assert(bhash_tls13_write(peer->tls, (uintptr_t)peer->payload, 500) == 500);
        blocked_send_fd = -1;
    }
    assert(close(gate[1]) == 0);
    assert(bhash_epoll_tls_pending(loop) == peers);
    assert(bhash_epoll_drain(loop, listener, 100) == 1);
    assert(bhash_epoll_ctl(loop, BHASH_EPOLL_DELETE, listener, 0, 0) == -1);
    assert(bhash_epoll_ctl(loop, BHASH_EPOLL_ADD, listener, BHASH_EPOLL_READ, 999) == -1);
    assert(bhash_tcp_close(listener) == 1);
    for (int i = 0; i < peers; i++)
        assert(bhash_tls13_write(connections[i].tls, (uintptr_t)connections[i].payload, 1) == BHASH_TLS13_CLOSED);

    int done = 0, silent_waiting = 0;
    bhash_epoll_event events[peers];
    for (int batches = 0; done < 2 || !silent_waiting; batches++) {
        assert(batches < 1000);
        int64_t count = bhash_epoll_wait(loop, events, peers, 10000);
        assert(count > 0);
        for (int64_t i = 0; i < count; i++) {
            uint64_t index = events[i].token - token_base;
            assert(index < peers);
            struct epoll_peer *peer = &connections[index];
            int64_t status = bhash_tls13_epoll_step(loop, peer->tls, peer->token);
            if (status == BHASH_TLS13_WANT_READ || status == BHASH_TLS13_WANT_WRITE) {
                if (index == silent && status == BHASH_TLS13_WANT_READ)
                    silent_waiting = 1;
                continue;
            }
            assert((index == orderly && status == BHASH_TLS13_CLOSED) ||
                   (index == abrupt && status == BHASH_TLS13_ERROR));
            bhash_tls13_free(peer->tls);
            bhash_bio_free(peer->bio);
            done++;
        }
    }
    unsigned char byte = 0;
    unsigned int wants = 0;
    assert(wait_for_tcp(gate[0], BHASH_TCP_WANT_READ, &wants) && read(gate[0], &byte, 1) == 1 && byte == 'd');
    assert(bhash_epoll_tls_pending(loop) == 1);
    epoll_test_clock = 1050;
    assert(bhash_epoll_drain(loop, -1, 200) == 1); // Repeating the drain cannot extend it.
    epoll_test_clock = 1100;
    assert(bhash_epoll_wait(loop, events, peers, 0) == 1);
    assert(events[0].token == connections[silent].token && events[0].events == BHASH_EPOLL_SHUTDOWN_TIMEOUT);
    assert(bhash_epoll_tls_pending(loop) == 0 && fcntl(connections[silent].fd, F_GETFD) >= 0);
    bhash_tls13_free(connections[silent].tls);
    bhash_bio_free(connections[silent].bio);
    assert(write(gate[0], "x", 1) == 1 && close(gate[0]) == 0);
    for (int i = 0; i < peers; i++) {
        int status;
        assert(waitpid(connections[i].child, &status, 0) == connections[i].child &&
               WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    epoll_test_clock = -1;
    bhash_epoll_free(loop);
    SSL_CTX_free(ctx);
    puts("OpenSSL epoll drain flushed queued data and distinguished close_notify, transport EOF, and timeout");
}

static void epoll_timeout_loopback_checks(X509 *server_leaf, X509 *peer_leaf, X509 *anchor,
                                          EVP_PKEY *peer_key, const unsigned char seed[32], time_t now)
{
    int active[2], stalled[2], gate[2];
    bhash_loopback_pair(active, 0);
    bhash_loopback_pair(stalled, 1);
    assert(pipe(gate) == 0);
    SSL_CTX *ctx = loopback_context(peer_leaf, anchor, peer_key, 0);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        assert(close(active[0]) == 0 && close(stalled[0]) == 0 && close(stalled[1]) == 0 &&
               close(gate[1]) == 0);
        SSL *ssl = SSL_new(ctx);
        assert(ssl && SSL_set_fd(ssl, active[1]) == 1 && SSL_accept(ssl) == 1);
        unsigned char byte;
        assert(SSL_read(ssl, &byte, 1) == 1 && SSL_write(ssl, &byte, 1) == 1);
        assert(read(gate[0], &byte, 1) == 1 && close(gate[0]) == 0);
        SSL_free(ssl);
        assert(close(active[1]) == 0);
        _exit(0);
    }
    assert(close(active[1]) == 0 && close(gate[0]) == 0);
    bhash_bio active_bio = bhash_bio_new_tcp(active[0], 1);
    bhash_bio stalled_bio = bhash_bio_new_tcp(stalled[1], 1);
    assert(active_bio && stalled_bio);
    bhash_tls13 client = loopback_connection(NULL, anchor, seed, now, 0, active_bio);
    bhash_tls13 server = loopback_connection(server_leaf, anchor, seed, now, 1, stalled_bio);
    bhash_epoll loop = bhash_epoll_new(2);
    assert(loop);
    const uint64_t client_token = 101, server_token = 202;
    epoll_test_clock = 1000;
    assert(bhash_tls13_epoll_add_timed(loop, client, BHASH_EPOLL_READ, client_token, 1000, 80) == 1);
    assert(bhash_tls13_epoll_add_timed(loop, server, BHASH_EPOLL_READ, server_token, 100, 0) == 1);

    int64_t handshake;
    unsigned int wants = 0;
    do {
        handshake = bhash_tls13_epoll_step(loop, client, client_token);
    } while (wait_for_tcp(active[0], handshake, &wants));
    assert(handshake == 1);

    epoll_test_clock = 1050;
    unsigned char request = 0x5a, reply = 0;
    assert(bhash_tls13_write(client, (uintptr_t)&request, 1) == 1);
    int64_t result;
    do {
        result = bhash_tls13_read(client, (uintptr_t)&reply, 1);
    } while (wait_for_tcp(active[0], result, &wants));
    assert(result == 1 && reply == request);
    const unsigned char partial_header[] = {22, 3};
    assert(write(stalled[0], partial_header, sizeof(partial_header)) == sizeof(partial_header));
    assert(wait_for_tcp(stalled[1], BHASH_TLS13_WANT_READ, &wants));
    assert(bhash_tls13_epoll_step(loop, server, server_token) == BHASH_TLS13_WANT_READ);

    // The client crossed its original idle deadline at 1080. Its application
    // exchange moved that deadline to 1130. The server's deadline stays 1100.
    epoll_test_clock = 1085;
    assert(bhash_tls13_epoll_step(loop, client, client_token) == 1);
    unsigned char version = 3;
    assert(write(stalled[0], &version, 1) == 1);
    assert(wait_for_tcp(stalled[1], BHASH_TLS13_WANT_READ, &wants));
    assert(bhash_tls13_epoll_step(loop, server, server_token) == BHASH_TLS13_WANT_READ);
    bhash_epoll_event events[2];
    epoll_test_clock = 1100;
    assert(bhash_epoll_wait(loop, events, 2, 0) == 1);
    assert(events[0].token == server_token && events[0].events == BHASH_EPOLL_HANDSHAKE_TIMEOUT);
    assert(bhash_tls13_step(server) == BHASH_TLS13_ERROR && fcntl(stalled[1], F_GETFD) >= 0);

    epoll_test_clock = 1129;
    assert(bhash_tls13_read(client, (uintptr_t)&reply, 1) == BHASH_TLS13_WANT_READ);
    epoll_test_clock = 1130;
    assert(bhash_tls13_write(client, (uintptr_t)&request, 1) == BHASH_TLS13_TIMEOUT);
    assert(bhash_epoll_wait(loop, events, 2, 0) == 1);
    assert(events[0].token == client_token && events[0].events == BHASH_EPOLL_IDLE_TIMEOUT);
    assert(bhash_epoll_wait(loop, events, 2, 0) == 0 && fcntl(active[0], F_GETFD) >= 0);
    epoll_test_clock = -1;

    bhash_tls13_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(active_bio);
    bhash_bio_free(stalled_bio);
    bhash_epoll_free(loop);
    assert(close(stalled[0]) == 0 && write(gate[1], "x", 1) == 1 && close(gate[1]) == 0);
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    SSL_CTX_free(ctx);
    puts("OpenSSL loopback verified independent epoll handshake and idle deadlines");
}
#endif

static void transfer_bhash(bhash_bio output, bhash_bio input)
{
    unsigned char fragment[53];
    while (bhash_bio_pending(output)) {
        int64_t bytes = bhash_bio_read(output, (uintptr_t)fragment, sizeof(fragment));
        assert(bytes > 0 && bhash_bio_write(input, (uintptr_t)fragment, bytes) == bytes);
    }
}

static void certificate_peer_checks(X509 *leaf, X509 *issuer, X509 *anchor, X509 *client_leaf, int send_issuer,
                            const unsigned char *key, int key_length, EVP_PKEY *client_key, time_t now,
                            const struct ca_locations *store)
{
    unsigned char *leaf_der = NULL, *issuer_der = NULL, *anchor_der = NULL, *client_der = NULL;
    unsigned char *client_private = NULL;
    int private_size = i2d_PrivateKey(client_key, &client_private);
    int leaf_size = i2d_X509(leaf, &leaf_der), issuer_size = i2d_X509(issuer, &issuer_der);
    int anchor_size = i2d_X509(anchor, &anchor_der), client_size = i2d_X509(client_leaf, &client_der);
    assert(leaf_size > 0 && issuer_size > 0 && anchor_size > 0 && client_size > 0 && private_size > 0);
    const bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf_der, leaf_size}, {(uintptr_t)issuer_der, issuer_size}
    };
    const bhash_tls13_der_certificate identity[] = {
        {(uintptr_t)client_der, client_size}, {(uintptr_t)issuer_der, issuer_size}
    };
    const char dns[] = "server.example.test";
    unsigned char fingerprint[32], observed[32], entropy[64];
    unsigned length;
    assert(X509_digest(client_leaf, EVP_sha256(), fingerprint, &length) && length == sizeof(fingerprint));
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 300);
    assert(cache);
    bhash_tls13_session ticket = 0;
    int resumable = !store || (!store->directory && (store->file || store->crl || store->ocsp || store->server_status));
    int rejected = store && store->reject;
    const struct server_status *status = store ? store->server_status : NULL;
    const int stapled = status && status->require_staple;
    if (stapled)
        assert(resumable);
    for (int round = 0; round < (resumable ? 3 : 2); round++) {
        bhash_bio si = bhash_bio_new(), so = bhash_bio_new(), ci = bhash_bio_new(), co = bhash_bio_new();
        assert(si && so && ci && co);
        random_bytes(entropy, sizeof(entropy));
        bhash_tls13 server;
        if (EVP_PKEY_is_a(X509_get0_pubkey(leaf), "EC"))
            server = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, (uintptr_t)key,
                                                       key_length, (uintptr_t)entropy, si, so);
        else if (key_length)
            server = bhash_tls13_server_new_x509_rsa((uintptr_t)chain, 2, (uintptr_t)key,
                key_length, (uintptr_t)entropy, si, so);
        else
            server = bhash_tls13_server_new_x509((uintptr_t)chain, 2, (uintptr_t)key,
                (uintptr_t)entropy, si, so);
        assert(server);
        if (status && status->cache) {
            assert(bhash_tls13_server_set_ocsp_cache(server, status->cache, (uintptr_t)anchor_der, anchor_size));
        } else if (status && status->staple_count) {
            assert(bhash_tls13_server_set_ocsp_files(server, (uintptr_t)status->staples, status->staple_count));
            if (stapled)
                assert(bhash_tls13_server_verify_ocsp_staples(server, (uintptr_t)anchor_der, anchor_size) == !status->alert);
        }
        random_bytes(entropy, sizeof(entropy));
        bhash_tls13 client;
        int options = stapled ? BHASH_TLS13_CLIENT_REQUIRE_OCSP_STAPLE : 0;
        if (round == 0) {
            client = bhash_tls13_new_x509_ex((uintptr_t)anchor_der, anchor_size, (uintptr_t)dns,
                sizeof(dns) - 1, now, (uintptr_t)entropy, ci, co, options);
        } else {
            require_client_identity(server, (uintptr_t)anchor_der, anchor_size, now,
                                    store && store->server_status ? NULL : store);
            assert(bhash_tls13_server_enable_resumption(server, cache));
            if (round == 1) {
                client = bhash_tls13_new_x509_ex((uintptr_t)anchor_der, anchor_size, (uintptr_t)dns,
                    sizeof(dns) - 1, now, (uintptr_t)entropy, ci, co, options | BHASH_TLS13_CLIENT_DEFER_KEY_SHARE);
                assert(bhash_tls13_client_set_certificate(client, (uintptr_t)identity, send_issuer ? 2 : 1,
                                                         (uintptr_t)client_private, private_size));
            } else {
                client = bhash_tls13_resume_mtls(ticket, (uintptr_t)fingerprint, (uintptr_t)entropy, ci, co, 0);
                bhash_tls13_session_free(ticket);
            }
        }
        if (!client)
            fprintf(stderr, "Certificate peer round %d could not start the client\n", round);
        assert(client);
        if (store && store->server_status && round < 2)
            set_server_status(client, store->server_status);
        for (int step = 0; step < 4; step++) {
            transfer_bhash(co, si);
            int64_t server_status = bhash_tls13_step(server);
            if (server_status == BHASH_TLS13_ERROR && rejected && round == 1) {
                assert(!bhash_tls13_server_client_cert_sha256(server, (uintptr_t)observed));
                assert(!bhash_tls13_server_early_client_cert_sha256(server, (uintptr_t)observed));
                transfer_bhash(so, ci);
                assert(bhash_tls13_read(client, (uintptr_t)observed, sizeof(observed)) == BHASH_TLS13_ERROR);
                break;
            }
            assert(server_status >= 0);
            transfer_bhash(so, ci);
            int64_t client_status = bhash_tls13_step(client);
            if (store && store->server_status && store->server_status->alert) {
                assert(client_status == BHASH_TLS13_ERROR && !bhash_tls13_take_session(client));
                assert(bhash_bio_pending(co) > 0);
                transfer_bhash(co, si);
                assert(bhash_tls13_step(server) == BHASH_TLS13_ERROR);
                break;
            }
            if (client_status < 0)
                fprintf(stderr, "Certificate peer round %d step %d failed on the client\n", round, step);
            assert(client_status >= 0);
            if (server_status == 1 && client_status == 1)
                break;
        }
        if ((rejected && round == 1) || (store && store->server_status && store->server_status->alert)) {
            assert(bhash_tls13_step(server) == BHASH_TLS13_ERROR);
            bhash_tls13_free(client);
            bhash_tls13_free(server);
            bhash_bio_free(ci);
            bhash_bio_free(co);
            bhash_bio_free(si);
            bhash_bio_free(so);
            break;
        }
        assert(bhash_tls13_step(client) == 1 && bhash_tls13_step(server) == 1);
        if (round) {
            assert(bhash_tls13_server_client_cert_sha256(server, (uintptr_t)observed));
            assert(memcmp(observed, fingerprint, sizeof(fingerprint)) == 0);
            assert(bhash_tls13_client_cert_sha256(client, (uintptr_t)observed));
            assert(memcmp(observed, fingerprint, sizeof(fingerprint)) == 0);
        }
        const unsigned char message[] = "Certificate handshake";
        unsigned char received[sizeof(message)];
        assert(bhash_tls13_write(client, (uintptr_t)message, sizeof(message)) == sizeof(message));
        transfer_bhash(co, si);
        assert(bhash_tls13_read(server, (uintptr_t)received, sizeof(received)) == sizeof(received));
        assert(memcmp(received, message, sizeof(received)) == 0);
        assert(bhash_tls13_write(server, (uintptr_t)received, sizeof(received)) == sizeof(received));
        transfer_bhash(so, ci);
        assert(bhash_tls13_read(client, (uintptr_t)received, sizeof(received)) == sizeof(received));
        assert(memcmp(received, message, sizeof(received)) == 0);
        ticket = bhash_tls13_take_session(client);
        assert((ticket != 0) == (round != 0 && resumable));
        bhash_tls13_free(client);
        bhash_tls13_free(server);
        bhash_bio_free(ci);
        bhash_bio_free(co);
        bhash_bio_free(si);
        bhash_bio_free(so);
    }
    bhash_tls13_session_free(ticket);
    bhash_tls13_server_sessions_free(cache);
    OPENSSL_free(leaf_der);
    OPENSSL_free(issuer_der);
    OPENSSL_free(anchor_der);
    OPENSSL_free(client_der);
    OPENSSL_clear_free(client_private, private_size);
}

static void p256_checks(time_t now)
{
    EVP_PKEY *root_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    EVP_PKEY *issuer_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    EVP_PKEY *server_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    EVP_PKEY *client_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    assert(root_key && issuer_key && server_key && client_key);
    X509 *root = make_cert(root_key, NULL, root_key, 1, now - 7200, now + 7200, NULL, NULL);
    replace_extension(root, root, NID_basic_constraints, "critical,CA:TRUE,pathlen:1");
    assert(X509_sign(root, root_key, EVP_sha256()) > 0);
    // The intermediate expires first, so the resumed identity must expire with it.
    X509 *issuer = make_cert(issuer_key, root, root_key, 2, now - 3600, now + 900, NULL, NULL);
    assert(X509_NAME_add_entry_by_txt(X509_get_subject_name(issuer), "OU", MBSTRING_ASC,
                                     (const unsigned char *)"Intermediate", -1, -1, 0) == 1);
    replace_extension(issuer, root, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    replace_extension(issuer, root, NID_key_usage, "critical,keyCertSign");
    assert(X509_sign(issuer, root_key, EVP_sha256()) > 0);
    const char *san = "DNS:server.example.test";
    X509 *leaf = make_cert(server_key, issuer, issuer_key, 3, now - 1800, now + 1800, san, "serverAuth");
    X509 *direct = make_cert(server_key, root, root_key, 4, now - 1800, now + 1800, san, "serverAuth");
    X509 *client = make_cert(client_key, issuer, issuer_key, 5, now - 1800, now + 1800, NULL, "clientAuth");
    unsigned char *sec1 = NULL, *pkcs8 = NULL, *der = NULL;
    int sec1_size = i2d_PrivateKey(server_key, &sec1);
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(server_key);
    assert(info);
    int pkcs8_size = i2d_PKCS8_PRIV_KEY_INFO(info, &pkcs8);
    PKCS8_PRIV_KEY_INFO_free(info);
    int der_size = i2d_X509(direct, &der);
    assert(sec1_size > 0 && pkcs8_size > 0 && der_size > 0);
    const bhash_tls13_der_certificate chain = {(uintptr_t)der, der_size};
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    // The embedded public point and the named curve must match the private scalar.
    sec1[sec1_size - 1] ^= 1;
    assert(!bhash_tls13_server_new_x509_p256((uintptr_t)&chain, 1, (uintptr_t)sec1, sec1_size,
                                            (uintptr_t)entropy, input, output));
    sec1[sec1_size - 1] ^= 1;
    assert(!bhash_tls13_server_new_x509_p256((uintptr_t)&chain, 1, (uintptr_t)pkcs8, pkcs8_size - 1,
                                            (uintptr_t)entropy, input, output));
    assert(!bhash_bio_pending(output));
    bhash_bio_free(input);
    bhash_bio_free(output);
    client_auth_handshake(root, issuer, leaf, server_key, client, client_key, now, AUTH_CHAIN);
    client_auth_handshake(root, issuer, leaf, server_key, client, client_key, now, AUTH_RETRY);
    puts("P-256 mTLS Bhash client to OpenSSL server passed");
    client_auth_handshake(root, issuer, leaf, server_key, client, client_key, now, AUTH_ALPN);
    puts("ALPN Bhash client to OpenSSL server passed with retry and mTLS");
    const char *suites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"};
    for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        client_auth_cipher(root, issuer, leaf, server_key, client, client_key, now, AUTH_CHAIN, suites[i]);
        client_auth_cipher(root, issuer, leaf, server_key, client, client_key, now, AUTH_RETRY, suites[i]);
        printf("%s Bhash client to OpenSSL server passed mTLS, retry, KeyUpdate and shutdown\n", suites[i]);
    }
    mutual_tls_chain_with_key(direct, root, sec1, sec1_size, root, client, client_key,
                              now, issuer, 0, NULL, NULL);
    puts("P-256 mTLS OpenSSL client to Bhash server passed");
    certificate_peer_checks(leaf, issuer, root, client, 1, pkcs8, pkcs8_size, client_key, now, NULL);
    puts("P-256 mTLS Bhash peers with intermediate chains, retry and resumption passed");
    OPENSSL_clear_free(sec1, sec1_size);
    OPENSSL_clear_free(pkcs8, pkcs8_size);
    OPENSSL_free(der);
    X509_free(client);
    X509_free(direct);
    X509_free(leaf);
    X509_free(issuer);
    X509_free(root);
    EVP_PKEY_free(client_key);
    EVP_PKEY_free(server_key);
    EVP_PKEY_free(issuer_key);
    EVP_PKEY_free(root_key);
}

static void rsa_server_checks(X509 *issuer, X509 *anchor, EVP_PKEY *issuer_key, EVP_PKEY *root_key, time_t now)
{
    EVP_PKEY *key = rsa_key(2048);
    X509 *leaf = make_cert(key, issuer, issuer_key, 63, now - 3600, now + 3600,
                          "DNS:server.example.test", "serverAuth");
    EVP_PKEY *client_key = rsa_key(2048);
    X509 *client_leaf = make_cert(client_key, anchor, root_key, 64, now - 3600, now + 3600, NULL, "clientAuth");
    unsigned char *pkcs1 = NULL, *pkcs8 = NULL, *wrong_key = NULL, *der = NULL;
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
    assert(info);
    int size = i2d_PrivateKey(key, &pkcs1);
    int wrapped_size = i2d_PKCS8_PRIV_KEY_INFO(info, &pkcs8);
    int wrong_size = i2d_PrivateKey(issuer_key, &wrong_key);
    int der_size = i2d_X509(leaf, &der);
    assert(size > 0 && wrapped_size > 0 && wrong_size > 0 && der_size > 0);
    PKCS8_PRIV_KEY_INFO_free(info);
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    const bhash_tls13_der_certificate chain = {(uintptr_t)der, der_size};
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    assert(input && output);
    assert(!bhash_tls13_server_new_x509_rsa((uintptr_t)&chain, 1, (uintptr_t)wrong_key,
                                            wrong_size, (uintptr_t)entropy, input, output));
    assert(!bhash_bio_pending(output));
    bhash_bio_free(input);
    bhash_bio_free(output);
    const char *suites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"};
    for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        x509_server_cipher(leaf, issuer, anchor, pkcs8, wrapped_size, X509_SERVER_OK, 1, NULL, suites[i]);
        x509_server_cipher(leaf, issuer, anchor, pkcs1, size, X509_SERVER_RETRY, 0, NULL, suites[i]);
        printf("%s OpenSSL client to Bhash server passed authentication, retry, KeyUpdate and shutdown\n", suites[i]);
    }
    x509_server_handshake(leaf, issuer, anchor, pkcs8, wrapped_size, X509_SERVER_OK, 1, NULL);
    x509_server_handshake(leaf, issuer, anchor, pkcs8, wrapped_size, X509_SERVER_ALPN, 1, NULL);
    x509_server_handshake(leaf, issuer, anchor, pkcs8, wrapped_size, X509_SERVER_ALPN_NO_MATCH, 1, NULL);
    x509_server_handshake(leaf, issuer, anchor, pkcs8, wrapped_size, X509_SERVER_ALPN_NO_OFFER, 1, NULL);
    puts("ALPN OpenSSL client to Bhash server passed with retry, server preference, no overlap and absent offer");
    x509_server_handshake(leaf, issuer, anchor, pkcs1, size, X509_SERVER_RETRY, 0, NULL);
    x509_server_handshake(leaf, issuer, anchor, pkcs1, size, X509_SERVER_NO_SIGNATURE, 0, NULL);
    x509_server_handshake(leaf, issuer, anchor, pkcs1, size, X509_SERVER_NO_CERT_SIGNATURE, 0, NULL);
    certificate_peer_checks(leaf, issuer, anchor, client_leaf, 0, pkcs8, wrapped_size, client_key, now, NULL);
    OPENSSL_clear_free(pkcs1, size);
    OPENSSL_clear_free(pkcs8, wrapped_size);
    OPENSSL_clear_free(wrong_key, wrong_size);
    OPENSSL_free(der);
    X509_free(client_leaf);
    EVP_PKEY_free(client_key);
    X509_free(leaf);
    EVP_PKEY_free(key);
    puts("RSA-2048 TLS server passed OpenSSL RSA-PSS and Bhash peer mTLS, retry and resumption checks");
}

static void server_trust_checks(X509 *direct, X509 *server_leaf, X509 *issuer, X509 *root, X509 *other,
                                const unsigned char seed[32], X509 *client_leaf, EVP_PKEY *client_key,
                                time_t now)
{
    char directory[] = "build/client-trust.XXXXXX";
    assert(mkdtemp(directory));
    char bundle[128], wrong[128], hashed[128];
    snprintf(bundle, sizeof(bundle), "%s/roots.pem", directory);
    snprintf(wrong, sizeof(wrong), "%s/other.pem", directory);
    snprintf(hashed, sizeof(hashed), "%s/%08lx.0", directory, X509_subject_name_hash(root));
    FILE *pem = fopen(bundle, "w");
    assert(pem && PEM_write_X509(pem, other) && PEM_write_X509(pem, root) && !fclose(pem));
    pem = fopen(wrong, "w");
    assert(pem && PEM_write_X509(pem, other) && !fclose(pem));
    pem = fopen(hashed, "w");
    assert(pem && PEM_write_X509(pem, root) && !fclose(pem));

    const struct ca_locations stores[] = {
        {.file = bundle}, {.directory = directory}, {.file = wrong, .directory = directory}
    };
    for (size_t i = 0; i < sizeof(stores) / sizeof(stores[0]); i++) {
        certificate_peer_checks(server_leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &stores[i]);
        mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key,
                                   now, issuer, 0, NULL, &stores[i]);
    }

    // Only the bundle can safely scope a ticket. Replacing its contents at the same
    // path must force a full handshake, even when the client offers the old ticket.
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 300);
    assert(cache);
    struct mutual_tls_ticket attempt = {.cache = cache};
    SSL_SESSION *ticket = mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key,
                                                     now, issuer, 0, &attempt, &stores[0]);
    assert(ticket);
    attempt.offered = ticket;
    attempt.resumed_leaf = client_leaf;
    SSL_SESSION_free(mutual_tls_chain_handshake(direct, root, seed, root, NULL, NULL,
                                                now, NULL, 0, &attempt, &stores[0]));
    assert(rename(wrong, bundle) == 0);
    attempt.resumed_leaf = NULL;
    mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key, now, issuer,
                               SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, &attempt, &stores[0]);
    SSL_SESSION_free(ticket);
    attempt.offered = NULL;
    attempt.expect_no_ticket = 1;
    mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key, now, issuer,
                               0, &attempt, &stores[1]);
    assert(unlink(hashed) == 0);
    mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key, now, issuer,
                               SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL, &stores[1]);
    bhash_tls13_server_sessions_free(cache);
    assert(unlink(bundle) == 0 && rmdir(directory) == 0);
    puts("Bhash server mTLS CA bundle, directory, combined trust and ticket scope passed");
}

static void write_client_crl(FILE *out, X509 *issuer, EVP_PKEY *key, X509 *revoked,
                             time_t first, time_t next)
{
    X509_CRL *crl = X509_CRL_new();
    ASN1_TIME *start = ASN1_TIME_set(NULL, first), *end = ASN1_TIME_set(NULL, next);
    assert(crl && start && end && X509_CRL_set_version(crl, 1));
    assert(X509_CRL_set_issuer_name(crl, X509_get_subject_name(issuer)));
    assert(X509_CRL_set1_lastUpdate(crl, start) && X509_CRL_set1_nextUpdate(crl, end));
    if (revoked) {
        X509_REVOKED *entry = X509_REVOKED_new();
        assert(entry && X509_REVOKED_set_serialNumber(entry, X509_get_serialNumber(revoked)));
        assert(X509_REVOKED_set_revocationDate(entry, start) && X509_CRL_add0_revoked(crl, entry));
    }
    const EVP_MD *digest = EVP_PKEY_is_a(key, "ED25519") ? NULL : EVP_sha256();
    assert(X509_CRL_sign(crl, key, digest) > 0 && PEM_write_X509_CRL(out, crl));
    ASN1_TIME_free(start);
    ASN1_TIME_free(end);
    X509_CRL_free(crl);
}

static void direct_server_crl_checks(X509 *leaf, X509 *root, EVP_PKEY *root_key, EVP_PKEY *key, time_t now)
{
    char path[] = "build/direct-crl.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *out = fdopen(fd, "w");
    assert(out);
    write_client_crl(out, root, root_key, NULL, now - 60, now + 60);
    assert(!fclose(out));
    bhash_tls13_session ticket = chain_handshake("direct issuer", root, leaf, key, "server.example.test",
                                                 now, NULL, 1, 1, 17, &(struct server_status){.crl = path});
    assert(ticket && !unlink(path));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    assert(input && output);
    assert(!bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output));
    assert(!bhash_bio_pending(output));
    bhash_tls13_session_free(ticket);
    bhash_bio_free(input);
    bhash_bio_free(output);
}

static void client_crl_checks(X509 *leaf, X509 *issuer, X509 *root, EVP_PKEY *root_key,
                              EVP_PKEY *issuer_key, EVP_PKEY *key, const unsigned char seed[32],
                              X509 *client_leaf, EVP_PKEY *client_key, time_t now)
{
    char path[] = "build/server-crl.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !close(fd));
    const int revoked = SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED;
    const int invalid = SSL_R_SSLV3_ALERT_BAD_CERTIFICATE;
    enum { CLEAN, REVOKED_LEAF, REVOKED_CA, MISSING_ROOT, MISSING_ISSUER, STALE, FUTURE, BAD_SIGNATURE };
    const struct {
        const char *name;
        int alert;
    } cases[] = {
        [CLEAN] = {"current CRLs", 0},
        [REVOKED_LEAF] = {"revoked server", revoked},
        [REVOKED_CA] = {"revoked intermediate", revoked},
        [MISSING_ROOT] = {"missing root CRL", invalid},
        [MISSING_ISSUER] = {"missing issuer CRL", invalid},
        [STALE] = {"expired CRL", invalid},
        [FUTURE] = {"future CRL", invalid},
        [BAD_SIGNATURE] = {"wrong CRL signature", invalid}
    };
    bhash_tls13_session ticket = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        FILE *out = fopen(path, "w");
        assert(out);
        if (i != MISSING_ROOT)
            write_client_crl(out, root, root_key, i == REVOKED_CA ? issuer : NULL, now - 60, now + 300);
        if (i != MISSING_ISSUER)
            write_client_crl(out, issuer, i == BAD_SIGNATURE ? root_key : issuer_key, i == REVOKED_LEAF ? leaf : NULL,
                             i == FUTURE ? now + 10 : now - 60, i == STALE ? now - 1 : now + 60);
        assert(!fclose(out));
        if (i == REVOKED_LEAF) {
            // A changed bundle must prevent even the first 0-RTT ClientHello.
            bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
            unsigned char entropy[64];
            random_bytes(entropy, sizeof(entropy));
            assert(input && output && ticket);
            assert(!bhash_tls13_resume_early(ticket, (uintptr_t)entropy, input, output));
            assert(!bhash_bio_pending(output));
            assert(!bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output));
            bhash_bio_free(input);
            bhash_bio_free(output);
            bhash_tls13_session_free(ticket);
        }
        const struct server_status status = {.crl = path, .alert = cases[i].alert};
        const struct ca_locations policy = {.server_status = &status};
        certificate_peer_checks(leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &policy);
        ticket = chain_handshake(cases[i].name, root, leaf, key, "server.example.test", now,
                                 issuer, 1, !cases[i].alert, 17, &status);
        assert((ticket != 0) == !cases[i].alert);
    }
    assert(!unlink(path));
    puts("Bhash client server CRL checks passed with Bhash and OpenSSL, including ticket and 0-RTT rejection");
}

static void server_crl_checks(X509 *direct, X509 *server_leaf, const unsigned char seed[32],
                              X509 *root, EVP_PKEY *root_key, X509 *issuer, EVP_PKEY *issuer_key,
                              X509 *client_leaf, EVP_PKEY *client_key, time_t now)
{
    char path[] = "build/client-crl.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !close(fd));
    char bundle[] = "build/crl-root.XXXXXX";
    fd = mkstemp(bundle);
    assert(fd >= 0);
    FILE *pem = fdopen(fd, "w");
    assert(pem && PEM_write_X509(pem, root) && !fclose(pem));
    struct ca_locations policy = {.crl = path};
    const int revoked = SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED;
    const int invalid = SSL_R_SSLV3_ALERT_BAD_CERTIFICATE;
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 300);
    assert(cache);
    struct mutual_tls_ticket attempt = {.cache = cache};
    SSL_SESSION *ticket = NULL;
    enum { CLEAN, LEAF, INTERMEDIATE, NO_ROOT, NO_ISSUER, EXPIRED, FUTURE, BAD_SIGNATURE };
    for (int test = CLEAN; test <= BAD_SIGNATURE; test++) {
        pem = fopen(path, "w");
        assert(pem);
        if (test != NO_ROOT)
            write_client_crl(pem, root, root_key, test == INTERMEDIATE ? issuer : NULL, now - 60, now + 120);
        if (test != NO_ISSUER)
            write_client_crl(pem, issuer, test == BAD_SIGNATURE ? client_key : issuer_key,
                             test == LEAF ? client_leaf : NULL, test == FUTURE ? now + 10 : now - 60,
                             test == EXPIRED ? now - 1 : now + 60);
        assert(!fclose(pem));
        int alert = test == CLEAN ? 0 : test == LEAF || test == INTERMEDIATE ? revoked : invalid;
        policy.reject = alert != 0;
        if (test <= INTERMEDIATE) {
            certificate_peer_checks(server_leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &policy);
            policy.file = bundle;
            certificate_peer_checks(server_leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &policy);
            policy.file = NULL;
        }
        // The old ticket must fail under the changed CRL, even at the same path.
        attempt.offered = ticket;
        SSL_SESSION *fresh = mutual_tls_chain_handshake(direct, root, seed, root, client_leaf,
            client_key, now, issuer, alert, &attempt, &policy);
        if (test == CLEAN) {
            ticket = fresh;
            assert(ticket && SSL_SESSION_get_ticket_lifetime_hint(ticket) <= 60);
            attempt.offered = ticket;
            attempt.resumed_leaf = client_leaf;
            SSL_SESSION_free(mutual_tls_chain_handshake(direct, root, seed, root, NULL, NULL,
                                                       now, NULL, 0, &attempt, &policy));
            attempt.resumed_leaf = NULL;
            mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key,
                                       now + 61, issuer, invalid, &attempt, &policy);
        } else {
            assert(!fresh);
        }
    }
    SSL_SESSION_free(ticket);
    bhash_tls13_server_sessions_free(cache);
    assert(!unlink(path) && !unlink(bundle));
    puts("Bhash server mTLS CRL checks passed with both clients, including revocation and ticket expiry");
}

static void stapled_server_tickets(X509 *leaf, X509 *root, EVP_PKEY *root_key,
                                   const unsigned char seed[32], const char *file)
{
    unsigned char *der = NULL;
    int length = i2d_X509(leaf, &der);
    assert(length > 0);
    bhash_tls13_der_certificate chain = {(uintptr_t)der, length};
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), root) == 1);
    struct server_staple staple = {.file = file, .anchor = root, .verified = 1};
    assert(SSL_CTX_set_app_data(ctx, &staple));
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(8, 300);
    assert(cache);
    const char *host = "server.example.test";
    SSL_SESSION *first = ticket_server_handshake(ctx, &chain, seed, host, cache, NULL, 0, TEST_EARLY_LIMIT);
    early_server_handshake(ctx, &chain, seed, cache, first, EARLY_SERVER_ACCEPT, 37);
    early_server_handshake(ctx, &chain, seed, cache, first, EARLY_SERVER_USED_TICKET, 37);
    SSL_SESSION *fresh = ticket_server_handshake(ctx, &chain, seed, host, cache, NULL, 0, TEST_EARLY_LIMIT);
    SSL_SESSION *second = ticket_server_handshake(ctx, &chain, seed, host, cache, fresh, 1, TEST_EARLY_LIMIT);
    SSL_SESSION_free(fresh);
    assert(SSL_SESSION_get_ticket_lifetime_hint(second) <= SSL_SESSION_get_ticket_lifetime_hint(first));
    // A different valid staple forces a new certificate exchange and a fresh ticket.
    time_t now = time(NULL);
    write_client_ocsp(file, root, leaf, root, root_key, V_OCSP_CERTSTATUS_GOOD, now - 30, now + 60);
    early_server_handshake(ctx, &chain, seed, cache, second, EARLY_SERVER_USED_TICKET, 37);
    SSL_SESSION *third = ticket_server_handshake(ctx, &chain, seed, host, cache, second, 0, TEST_EARLY_LIMIT);
#ifdef BHASH_TEST_WRAP_SYSCALL
    // Expiry alone must also prevent reuse when the DER response has not changed.
    clock_offset = 61;
    staple.verified = 0;
    early_server_handshake(ctx, &chain, seed, cache, third, EARLY_SERVER_USED_TICKET, 37);
    clock_offset = 61;
    assert(!ticket_server_handshake(ctx, &chain, seed, host, cache, third, 0, -1));
    clock_offset = 0;
#endif
    // A revoked response cannot authorize the previous ticket or issue a new one.
    staple.verified = 0;
    write_client_ocsp(file, root, leaf, root, root_key, V_OCSP_CERTSTATUS_REVOKED, now - 30, now + 60);
    early_server_handshake(ctx, &chain, seed, cache, third, EARLY_SERVER_USED_TICKET, 37);
    assert(!ticket_server_handshake(ctx, &chain, seed, host, cache, third, 0, -1));
    SSL_SESSION_free(third);
    SSL_SESSION_free(second);
    SSL_SESSION_free(first);
    bhash_tls13_server_sessions_free(cache);
    SSL_CTX_free(ctx);
    OPENSSL_free(der);
}

// Inspect Bhash's request with OpenSSL, then return an independently signed response.
static ssize_t responder_read(SSL *tls, int peer, void *data, size_t size)
{
    return tls ? SSL_read(tls, data, (int)size) : read(peer, data, size);
}

static ssize_t responder_write(SSL *tls, int peer, const void *data, size_t size)
{
    return tls ? SSL_write(tls, data, (int)size) : write(peer, data, size);
}

static pid_t serve_ocsp(int listener, X509 *leaf, X509 *issuer, const char *path,
                        SSL_CTX *context, const char *host, int expect_tls_failure)
{
    pid_t child = fork();
    assert(child >= 0);
    if (child)
        return child;
    alarm(10);
    int peer = accept(listener, NULL, NULL);
    assert(peer >= 0);
    SSL *tls = NULL;
    if (context) {
        tls = SSL_new(context);
        assert(tls && SSL_set_fd(tls, peer));
        int result = SSL_accept(tls);
        if (expect_tls_failure) {
            assert(result <= 0);
            _exit(0);
        }
        assert(result == 1 && SSL_version(tls) == TLS1_3_VERSION);
        const char *sni = SSL_get_servername(tls, TLSEXT_NAMETYPE_host_name);
        if (!strcmp(host, "localhost"))
            assert(sni && !strcmp(sni, host));
        else
            assert(!sni);
    }
    char request[4096] = {0};
    size_t count = 0;
    while (!strstr(request, "\r\n\r\n")) {
        ssize_t n = responder_read(tls, peer, request + count, sizeof(request) - count - 1);
        assert(n > 0);
        count += (size_t)n;
    }
    struct sockaddr_in address;
    socklen_t length_addr = sizeof(address);
    assert(!getsockname(listener, (struct sockaddr *)&address, &length_addr));
    char expected_header[128];
    snprintf(expected_header, sizeof(expected_header), "POST /status HTTP/1.1\r\nHost: %s:%u\r\n", host,
             ntohs(address.sin_port));
    assert(strstr(request, expected_header));
    assert(strstr(request, "Content-Type: application/ocsp-request\r\n"));
    const char *length = strstr(request, "Content-Length: ");
    assert(length);
    size_t size = strtoul(length + strlen("Content-Length: "), NULL, 10);
    const unsigned char *der = (const unsigned char *)strstr(request, "\r\n\r\n") + 4;
    size_t total = (size_t)(der - (const unsigned char *)request) + size;
    assert(size && total <= sizeof(request));
    while (count < total) {
        ssize_t n = responder_read(tls, peer, request + count, total - count);
        assert(n > 0);
        count += (size_t)n;
    }
    OCSP_REQUEST *query = d2i_OCSP_REQUEST(NULL, &der, size);
    assert(query && der == (const unsigned char *)request + total && OCSP_request_onereq_count(query) == 1);
    OCSP_CERTID *expected = OCSP_cert_to_id(EVP_sha256(), leaf, issuer);
    assert(expected && !OCSP_id_cmp(expected, OCSP_onereq_get0_id(OCSP_request_onereq_get0(query, 0))));
    OCSP_CERTID_free(expected);
    OCSP_REQUEST_free(query);
    unsigned char response[16384];
    FILE *file = fopen(path, "rb");
    assert(file);
    size = fread(response, 1, sizeof(response), file);
    assert(size && size < sizeof(response) && !fclose(file));
    int header = snprintf(request, sizeof(request), "HTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\n"
                          "Content-Length: %zu\r\n\r\n", size);
    assert(header > 0 && responder_write(tls, peer, request, header - 1) == header - 1);
    assert(responder_write(tls, peer, request + header - 1, 1) == 1);
    assert(responder_write(tls, peer, response, size) == (ssize_t)size);
    SSL_free(tls);
    assert(!close(peer));
    _exit(0);
}

static pid_t ocsp_responder(int listener, X509 *leaf, X509 *issuer, const char *path)
{
    return serve_ocsp(listener, leaf, issuer, path, NULL, "localhost", 0);
}

static void wait_for_ocsp(pid_t child)
{
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static bhash_tls13 discovery_server(X509 *leaf, X509 *issuer, const unsigned char seed[32],
                                    bhash_bio input, bhash_bio output)
{
    unsigned char *der = NULL, *issuer_der = NULL;
    int size = i2d_X509(leaf, &der), issuer_size = issuer ? i2d_X509(issuer, &issuer_der) : 0;
    assert(size > 0 && (!issuer || issuer_size > 0));
    const bhash_tls13_der_certificate chain[] = {{(uintptr_t)der, size}, {(uintptr_t)issuer_der, issuer_size}};
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)chain, issuer ? 2 : 1,
        (uintptr_t)seed, (uintptr_t)entropy, input, output);
    OPENSSL_free(der);
    OPENSSL_free(issuer_der);
    assert(server);
    return server;
}

static bhash_tls13_ocsp_cache discover_cache(X509 *leaf, X509 *issuer, const unsigned char seed[32],
                                             const bhash_tcp_endpoint *dns)
{
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    bhash_tls13 server = discovery_server(leaf, issuer, seed, input, output);
    bhash_tls13_ocsp_cache cache = bhash_tls13_server_ocsp_cache_from_aia(server, dns, 40000, 1500);
    assert(!bhash_bio_pending(output));
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    return cache;
}

static X509 *aia_certificate(X509 *leaf, X509 *root, EVP_PKEY *key, const char *value)
{
    X509 *cert = X509_dup(leaf);
    assert(cert);
    add_extension(cert, root, NID_info_access, value);
    assert(X509_sign(cert, key, EVP_sha256()) > 0);
    return cert;
}

static void aia_discovery_checks(X509 *leaf, X509 *root, EVP_PKEY *root_key, const unsigned char seed[32])
{
    const char *invalid[] = {
        "caIssuers;URI:http://127.0.0.1/issuer",
        "OCSP;URI:ftp://127.0.0.1/status",
        "OCSP;URI:http://user@127.0.0.1/status",
        "OCSP;URI:http://127.0.0.1:65536/status",
        "OCSP;URI:http://127.0.0.1/status#fragment",
        "OCSP;URI:http://[::1/status",
        "OCSP;URI:http://ocsp.example.test/status"
    };
    assert(!discover_cache(leaf, NULL, seed, NULL));
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        X509 *cert = aia_certificate(leaf, root, root_key, invalid[i]);
        assert(!discover_cache(cert, NULL, seed, NULL));
        X509_free(cert);
    }
    const char *valid[] = {"OCSP;URI:https://127.0.0.1/status", "OCSP;URI:http://127.0.0.1", "OCSP;URI:HTTP://[::1]:8080/status?test=1",
                           "OCSP;URI:http://[2001:db8::1]/status"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        X509 *cert = aia_certificate(leaf, root, root_key, valid[i]);
        bhash_tls13_ocsp_cache cache = discover_cache(cert, NULL, seed, NULL);
        assert(cache);
        bhash_tls13_ocsp_cache_free(cache);
        X509_free(cert);
    }
    struct sockaddr_in address;
    int listener = posix_loopback_listener(&address);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        alarm(10);
        int peer = accept(listener, NULL, NULL);
        assert(peer >= 0);
        unsigned char query[512];
        assert(read(peer, query, 2) == 2);
        size_t length = (size_t)query[0]*256 + query[1];
        assert(length >= 16 && length < sizeof(query) - 18);
        assert(read(peer, query + 2, length) == (ssize_t)length);
        const unsigned char question[] = "\x04ocsp\x07" "example\x04test\x00\x00\x01\x00\x01";
        assert(length == 12 + sizeof(question) - 1 && !memcmp(query + 14, question, sizeof(question) - 1));
        const unsigned char answer[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1};
        query[4] = 0x81;
        query[5] = 0x80;
        query[9] = 1;
        memcpy(query + 2 + length, answer, sizeof(answer));
        length += sizeof(answer);
        query[0] = (unsigned char)(length >> 8);
        query[1] = (unsigned char)length;
        assert(write(peer, query, length + 2) == (ssize_t)(length + 2));
        assert(!close(peer));
        _exit(0);
    }
    const bhash_tcp_endpoint dns = {.address = {127, 0, 0, 1}, .port = ntohs(address.sin_port), .family = BHASH_TCP_IPV4};
    X509 *cert = aia_certificate(leaf, root, root_key, "OCSP;URI:http://ocsp.example.test/status");
    bhash_tls13_ocsp_cache cache = discover_cache(cert, NULL, seed, &dns);
    wait_for_ocsp(child);
    assert(cache && !close(listener));
    bhash_tls13_ocsp_cache_free(cache);
    X509_free(cert);
}

static void https_staple_checks(X509 *leaf, X509 *root, EVP_PKEY *root_key,
                                const unsigned char seed[32], const char *path)
{
    struct sockaddr_in address;
    int listener = posix_loopback_listener(&address);
    time_t now = time(NULL);
    EVP_PKEY *tls_key = rsa_key(2048);
    X509 *tls_root = make_cert(tls_key, NULL, tls_key, 96, now - 3600, now + 3600, NULL, NULL);
    X509 *tls_leaf = make_cert(tls_key, tls_root, tls_key, 97, now - 3600, now + 3600,
                                "DNS:localhost,IP:127.0.0.1", "serverAuth");
    X509 *wrong_name = make_cert(tls_key, tls_root, tls_key, 98, now - 3600, now + 3600,
                                 "DNS:other.example.test", "serverAuth");
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    assert(context && SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(context, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(context, "X25519"));
    assert(SSL_CTX_use_PrivateKey(context, tls_key));
    char bundle[] = "build/https-ocsp.XXXXXX";
    int fd = mkstemp(bundle);
    assert(fd >= 0);
    FILE *pem = fdopen(fd, "w");
    assert(pem && PEM_write_X509(pem, tls_root) && !fclose(pem));
    unsigned char *root_der = NULL;
    int root_size = i2d_X509(root, &root_der);
    assert(root_size > 0);
    enum { DNS, IP, WRONG_HOST, UNTRUSTED };
    for (int test = DNS; test <= UNTRUSTED; test++) {
        const char *host = test == IP ? "127.0.0.1" : "localhost";
        char uri[256];
        // HTTPS must win even when the plaintext URI comes first.
        snprintf(uri, sizeof(uri), "OCSP;URI:http://127.0.0.1:1/status,OCSP;URI:https://%s:%u/status",
                 host, ntohs(address.sin_port));
        X509 *cert = aia_certificate(leaf, root, root_key, uri);
        bhash_tls13_ocsp_cache cache = discover_cache(cert, NULL, seed, NULL);
        assert(cache);
        assert(bhash_tls13_ocsp_cache_set_https_trust(cache, (uintptr_t)bundle, 0));
        assert(!bhash_tls13_ocsp_cache_set_https_trust(cache, (uintptr_t)bundle, 0));
        int failure = test == WRONG_HOST || test == UNTRUSTED;
        assert(SSL_CTX_use_certificate(context, test == WRONG_HOST ? wrong_name : tls_leaf));
        if (test == UNTRUSTED) {
            // A valid certificate from the OCSP signing CA is outside the HTTPS trust store.
            X509 *untrusted = make_cert(tls_key, root, root_key, 99, now - 3600, now + 3600,
                                         "DNS:localhost", "serverAuth");
            assert(SSL_CTX_use_certificate(context, untrusted));
            X509_free(untrusted);
        }
        write_client_ocsp(path, root, cert, root, root_key, V_OCSP_CERTSTATUS_GOOD, now - 60, now + 60);
        pid_t child = serve_ocsp(listener, cert, root, path, context, host, failure);
        bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
        bhash_tls13 server = discovery_server(cert, NULL, seed, input, output);
        assert(bhash_tls13_server_set_ocsp_cache(server, cache, (uintptr_t)root_der, root_size) == !failure);
        wait_for_ocsp(child);
        bhash_tls13_free(server);
#ifdef BHASH_TEST_WRAP_SYSCALL
        if (test == DNS) {
            clock_offset = 35;
            write_client_ocsp(path, root, cert, root, root_key, V_OCSP_CERTSTATUS_GOOD, now - 60, now + 90);
            child = serve_ocsp(listener, cert, root, path, context, host, 0);
            server = discovery_server(cert, NULL, seed, input, output);
            assert(bhash_tls13_server_set_ocsp_cache(server, cache, (uintptr_t)root_der, root_size));
            wait_for_ocsp(child);
            bhash_tls13_free(server);
            clock_offset = 65;
            assert(SSL_CTX_use_certificate(context, wrong_name));
            child = serve_ocsp(listener, cert, root, path, context, host, 1);
            server = discovery_server(cert, NULL, seed, input, output);
            assert(!bhash_tls13_server_set_ocsp_cache(server, cache, (uintptr_t)root_der, root_size));
            wait_for_ocsp(child);
            bhash_tls13_free(server);
            clock_offset = 0;
        }
#endif
        bhash_bio_free(input);
        bhash_bio_free(output);
        bhash_tls13_ocsp_cache_free(cache);
        X509_free(cert);
    }
    assert(!close(listener) && !unlink(bundle));
    SSL_CTX_free(context);
    OPENSSL_free(root_der);
    X509_free(tls_leaf);
    X509_free(wrong_name);
    X509_free(tls_root);
    EVP_PKEY_free(tls_key);
    puts("HTTPS AIA OCSP fetching passed with OpenSSL, DNS and IP SANs, trust and refresh checks");
}

static void fetched_staple_checks(X509 *leaf, X509 *root, EVP_PKEY *root_key,
                                  const unsigned char seed[32], const char *path)
{
    struct sockaddr_in address;
    int listener = posix_loopback_listener(&address);
    aia_discovery_checks(leaf, root, root_key, seed);
    https_staple_checks(leaf, root, root_key, seed, path);
    char aia[256];
    snprintf(aia, sizeof(aia), "caIssuers;URI:http://127.0.0.1/issuer,OCSP;URI:https://example.test/,"
             "OCSP;URI:http://localhost:%u/status", ntohs(address.sin_port));
    X509 *discovered = aia_certificate(leaf, root, root_key, aia);
    bhash_tls13_ocsp_cache cache = discover_cache(discovered, NULL, seed, NULL);
    assert(cache);
    leaf = discovered;
    unsigned char *der = NULL, *root_der = NULL;
    int size = i2d_X509(leaf, &der), root_size = i2d_X509(root, &root_der);
    assert(size > 0 && root_size > 0);
    bhash_tls13_der_certificate chain = {(uintptr_t)der, size};
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    assert(SSL_CTX_set1_groups_list(ctx, "X25519"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), root) == 1);
    struct server_staple staple = {.cache = cache, .anchor = root};
    assert(SSL_CTX_set_app_data(ctx, &staple));
    bhash_tls13_server_sessions sessions = bhash_tls13_server_sessions_new(8, 300);
    assert(sessions);
    const char *host = "server.example.test";
    time_t now = time(NULL);
    write_client_ocsp(path, root, leaf, root, root_key, V_OCSP_CERTSTATUS_GOOD, now - 60, now + 60);
    pid_t child = ocsp_responder(listener, leaf, root, path);
    SSL_SESSION *first = ticket_server_handshake(ctx, &chain, seed, host, sessions, NULL, 0, TEST_EARLY_LIMIT);
    wait_for_ocsp(child);
    early_server_handshake(ctx, &chain, seed, sessions, first, EARLY_SERVER_ACCEPT, 37);
    early_server_handshake(ctx, &chain, seed, sessions, first, EARLY_SERVER_USED_TICKET, 37);
    struct pollfd probe = {.fd = listener, .events = POLLIN};
    assert(poll(&probe, 1, 0) == 0);
#ifdef BHASH_TEST_WRAP_SYSCALL
    SSL_SESSION *old = ticket_server_handshake(ctx, &chain, seed, host, sessions, NULL, 0, TEST_EARLY_LIMIT);
    clock_offset = 35;
    write_client_ocsp(path, root, leaf, root, root_key, V_OCSP_CERTSTATUS_GOOD, now - 60, now + 90);
    child = ocsp_responder(listener, leaf, root, path);
    early_server_handshake(ctx, &chain, seed, sessions, old, EARLY_SERVER_USED_TICKET, 37);
    wait_for_ocsp(child);
    SSL_SESSION_free(old);
    clock_offset = 65;
    write_client_ocsp(path, root, leaf, root, root_key, V_OCSP_CERTSTATUS_REVOKED, now - 60, now + 120);
    child = ocsp_responder(listener, leaf, root, path);
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_tls13 server = bhash_tls13_server_new_x509((uintptr_t)&chain, 1, (uintptr_t)seed,
        (uintptr_t)entropy, input, output);
    assert(server && !bhash_tls13_server_set_ocsp_cache(server, cache, (uintptr_t)root_der, root_size));
    wait_for_ocsp(child);
    assert(!bhash_bio_pending(output));
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    clock_offset = 0;
#endif
    assert(!close(listener));
    SSL_SESSION_free(first);
    bhash_tls13_server_sessions_free(sessions);
    bhash_tls13_ocsp_cache_free(cache);
    SSL_CTX_free(ctx);
    OPENSSL_free(der);
    OPENSSL_free(root_der);
    X509_free(discovered);
    puts("AIA OCSP discovery, HTTP fetch, cache refresh and early-data replay checks passed");
}

static void aia_chain_checks(X509 *leaf, X509 *issuer, X509 *root, EVP_PKEY *root_key,
                             EVP_PKEY *issuer_key, const unsigned char seed[32],
                             X509 *client_leaf, EVP_PKEY *client_key, const char *leaf_path, const char *ca_path)
{
    struct sockaddr_in addresses[2];
    int listeners[] = {posix_loopback_listener(&addresses[0]), posix_loopback_listener(&addresses[1])};
    char uri[128];
    snprintf(uri, sizeof(uri), "OCSP;URI:http://localhost:%u/status", ntohs(addresses[0].sin_port));
    X509 *server_leaf = aia_certificate(leaf, issuer, issuer_key, uri);
    assert(!discover_cache(server_leaf, issuer, seed, NULL));
    snprintf(uri, sizeof(uri), "OCSP;URI:http://localhost:%u/status", ntohs(addresses[1].sin_port));
    X509 *server_ca = aia_certificate(issuer, root, root_key, uri);
    bhash_tls13_ocsp_cache cache = discover_cache(server_leaf, server_ca, seed, NULL);
    assert(cache);
    // The discovered cache must not be reused with another chain, even on a cold cache.
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    bhash_tls13 wrong = discovery_server(leaf, issuer, seed, input, output);
    unsigned char *root_der = NULL;
    int root_size = i2d_X509(root, &root_der);
    assert(root_size > 0 && !bhash_tls13_server_set_ocsp_cache(wrong, cache, (uintptr_t)root_der, root_size));
    OPENSSL_free(root_der);
    bhash_tls13_free(wrong);
    bhash_bio_free(input);
    bhash_bio_free(output);
    time_t now = time(NULL);
    write_client_ocsp(leaf_path, server_ca, server_leaf, server_ca, issuer_key, V_OCSP_CERTSTATUS_GOOD,
                      now - 60, now + 300);
    write_client_ocsp(ca_path, root, server_ca, root, root_key, V_OCSP_CERTSTATUS_GOOD,
                      now - 60, now + 300);
    pid_t children[] = {ocsp_responder(listeners[0], server_leaf, server_ca, leaf_path),
                        ocsp_responder(listeners[1], server_ca, root, ca_path)};
    const struct server_status status = {.require_staple = 1, .cache = cache};
    const struct ca_locations policy = {.server_status = &status};
    certificate_peer_checks(server_leaf, server_ca, root, client_leaf, 1, seed, 0, client_key, time(NULL), &policy);
    for (int i = 0; i < 2; i++) {
        wait_for_ocsp(children[i]);
        assert(!close(listeners[i]));
    }
    bhash_tls13_ocsp_cache_free(cache);
    X509_free(server_leaf);
    X509_free(server_ca);
    puts("AIA discovery passed with separate leaf and intermediate responders, mTLS and resumption");
}

static void stapling_checks(X509 *direct, X509 *leaf, X509 *issuer, X509 *root, EVP_PKEY *root_key,
                            EVP_PKEY *issuer_key, EVP_PKEY *key, const unsigned char seed[32],
                            X509 *client_leaf, EVP_PKEY *client_key)
{
    char folder[] = "build/staple.XXXXXX";
    assert(mkdtemp(folder));
    char direct_path[128], leaf_path[128], ca_path[128];
    snprintf(direct_path, sizeof(direct_path), "%s/direct.der", folder);
    snprintf(leaf_path, sizeof(leaf_path), "%s/leaf.der", folder);
    snprintf(ca_path, sizeof(ca_path), "%s/issuer.der", folder);
    const uintptr_t direct_files[] = {(uintptr_t)direct_path};
    const uintptr_t files[] = {(uintptr_t)leaf_path, (uintptr_t)ca_path};
    struct server_status status = {.require_staple = 1, .staples = direct_files};
    const int invalid = SSL_R_TLSV1_BAD_CERTIFICATE_STATUS_RESPONSE;
    const int revoked = SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED;
    enum { GOOD, MISSING, REVOKED, UNKNOWN, STALE, WRONG_CERT };
    for (int test = GOOD; test <= WRONG_CERT; test++) {
        time_t now = time(NULL);
        int result = test == REVOKED ? V_OCSP_CERTSTATUS_REVOKED :
                     test == UNKNOWN ? V_OCSP_CERTSTATUS_UNKNOWN : V_OCSP_CERTSTATUS_GOOD;
        write_client_ocsp(direct_path, root, test == WRONG_CERT ? issuer : direct, root, root_key,
                          result, now - 60, test == STALE ? now - 1 : now + 60);
        status.staple_count = test != MISSING;
        status.alert = test == GOOD ? 0 : test == REVOKED ? revoked : invalid;
        assert(!chain_handshake("OpenSSL staple", root, direct, key, "server.example.test", time(NULL),
                                NULL, 1, !status.alert, 17, &status));
        if (test == GOOD) {
            x509_server_handshake(direct, NULL, root, seed, 0, X509_SERVER_RETRY, 0, direct_path);
            x509_server_handshake(direct, NULL, root, seed, 0, X509_SERVER_OK, 1, direct_path);
            stapled_server_tickets(direct, root, root_key, seed, direct_path);
            fetched_staple_checks(direct, root, root_key, seed, direct_path);
        }
    }
    const struct ca_locations policy = {.server_status = &status};
    enum { BOTH, MISSING_CA, REVOKED_CA, REVOKED_SERVER, SWAPPED, NO_REQUEST };
    const uintptr_t reversed[] = {(uintptr_t)ca_path, (uintptr_t)leaf_path};
    for (int test = BOTH; test <= NO_REQUEST; test++) {
        time_t now = time(NULL);
        write_client_ocsp(leaf_path, issuer, leaf, issuer, issuer_key,
                          test == REVOKED_SERVER ? V_OCSP_CERTSTATUS_REVOKED : V_OCSP_CERTSTATUS_GOOD,
                          now - 60, now + 300);
        write_client_ocsp(ca_path, root, issuer, root, root_key,
                          test == REVOKED_CA ? V_OCSP_CERTSTATUS_REVOKED : V_OCSP_CERTSTATUS_GOOD,
                          now - 60, now + 300);
        status.staples = test == SWAPPED ? reversed : files;
        status.staple_count = test == MISSING_CA ? 1 : 2;
        status.require_staple = test != NO_REQUEST;
        status.alert = test == BOTH || test == NO_REQUEST ? 0 : invalid;
        certificate_peer_checks(leaf, issuer, root, client_leaf, 1, seed, 0, client_key, time(NULL), &policy);
    }
    aia_chain_checks(leaf, issuer, root, root_key, issuer_key, seed, client_leaf, client_key, leaf_path, ca_path);
    assert(!unlink(direct_path) && !unlink(leaf_path) && !unlink(ca_path) && !rmdir(folder));
    puts("TLS 1.3 OCSP stapling, resumption and 0-RTT passed in both directions with OpenSSL and Bhash peers");
}

static void client_ocsp_checks(X509 *leaf, X509 *issuer, X509 *root, EVP_PKEY *root_key,
                               EVP_PKEY *issuer_key, EVP_PKEY *key, const unsigned char seed[32],
                               X509 *client_leaf, EVP_PKEY *client_key)
{
    char folder[] = "build/server-ocsp.XXXXXX";
    assert(mkdtemp(folder));
    char leaf_path[128], issuer_path[128], crl_path[128];
    snprintf(leaf_path, sizeof(leaf_path), "%s/leaf.der", folder);
    snprintf(issuer_path, sizeof(issuer_path), "%s/issuer.der", folder);
    snprintf(crl_path, sizeof(crl_path), "%s/list.pem", folder);
    const uintptr_t paths[] = {(uintptr_t)issuer_path, (uintptr_t)leaf_path};
    const int revoked = SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED;
    const int invalid = SSL_R_SSLV3_ALERT_BAD_CERTIFICATE;
    enum { GOOD, LEAF_REVOKED, CA_REVOKED, MISSING_CA, MISSING_LEAF, UNKNOWN, STALE,
           NO_EXPIRY, WRONG_CERT, WRONG_SIGNER, BOTH_GOOD, CRL_REVOKED, OCSP_REVOKED };
    bhash_tls13_session ticket = 0;
    for (int test = GOOD; test <= OCSP_REVOKED; test++) {
        // OpenSSL signs each response with its current producedAt time.
        time_t now = time(NULL);
        write_client_ocsp(issuer_path, root, issuer, root, root_key,
                          test == CA_REVOKED ? V_OCSP_CERTSTATUS_REVOKED : V_OCSP_CERTSTATUS_GOOD,
                          now - 60, now + 300);
        int result = test == LEAF_REVOKED || test == OCSP_REVOKED ? V_OCSP_CERTSTATUS_REVOKED :
                     test == UNKNOWN ? V_OCSP_CERTSTATUS_UNKNOWN : V_OCSP_CERTSTATUS_GOOD;
        time_t next = test == STALE ? now - 1 : test == NO_EXPIRY ? 0 : now + 60;
        write_client_ocsp(leaf_path, issuer, test == WRONG_CERT ? client_leaf : leaf,
                          test == WRONG_SIGNER ? client_leaf : issuer, test == WRONG_SIGNER ? client_key : issuer_key,
                          result, now - 60, next);
        struct server_status status = {
            .ocsp = test == MISSING_CA ? paths + 1 : paths,
            .count = test == MISSING_CA || test == MISSING_LEAF ? 1 : 2,
            .alert = test == GOOD || test == BOTH_GOOD ? 0 :
                     test == LEAF_REVOKED || test == CA_REVOKED || test >= CRL_REVOKED ? revoked : invalid
        };
        if (test >= BOTH_GOOD) {
            FILE *out = fopen(crl_path, "w");
            assert(out);
            write_client_crl(out, root, root_key, NULL, now - 60, now + 300);
            write_client_crl(out, issuer, issuer_key, test == CRL_REVOKED ? leaf : NULL, now - 60, now + 300);
            assert(!fclose(out));
            status.crl = crl_path;
        }
        if (ticket) {
            // A changed response blocks resumption and 0-RTT before any bytes are sent.
            bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
            unsigned char entropy[64];
            random_bytes(entropy, sizeof(entropy));
            assert(input && output);
            assert(!bhash_tls13_resume_early(ticket, (uintptr_t)entropy, input, output));
            assert(!bhash_tls13_resume(ticket, (uintptr_t)entropy, input, output));
            assert(!bhash_bio_pending(output));
            bhash_tls13_session_free(ticket);
            bhash_bio_free(input);
            bhash_bio_free(output);
        }
        const struct ca_locations policy = {.server_status = &status};
        now = time(NULL);
        certificate_peer_checks(leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &policy);
        char description[64];
        snprintf(description, sizeof(description), "server OCSP case %d, issuer %s", test,
                 EVP_PKEY_is_a(issuer_key, "ED25519") ? "Ed25519" : "RSA");
        ticket = chain_handshake(description, root, leaf, key, "server.example.test", now,
                                 issuer, 1, !status.alert, 17, &status);
        assert((ticket != 0) == !status.alert);
    }
    assert(!unlink(crl_path) && !unlink(leaf_path) && !unlink(issuer_path) && !rmdir(folder));
    puts("Bhash TLS 1.3 client OCSP passed with both servers, including CRL policy, tickets and 0-RTT");
}

static void server_ocsp_checks(X509 *direct, X509 *server_leaf, const unsigned char seed[32],
                               X509 *root, EVP_PKEY *root_key, X509 *issuer, EVP_PKEY *issuer_key,
                               X509 *client_leaf, EVP_PKEY *client_key)
{
    char folder[] = "build/client-ocsp.XXXXXX";
    assert(mkdtemp(folder));
    char leaf_path[128], issuer_path[128], crl_path[128], bundle[128];
    snprintf(leaf_path, sizeof(leaf_path), "%s/leaf.der", folder);
    snprintf(issuer_path, sizeof(issuer_path), "%s/issuer.der", folder);
    snprintf(crl_path, sizeof(crl_path), "%s/check.crl", folder);
    snprintf(bundle, sizeof(bundle), "%s/root.pem", folder);
    const uintptr_t paths[] = {(uintptr_t)leaf_path, (uintptr_t)issuer_path};
    struct ca_locations policy = {.ocsp = paths, .ocsp_count = 2};
    FILE *pem = fopen(bundle, "w");
    assert(pem && PEM_write_X509(pem, root) && !fclose(pem));
    time_t start = time(NULL);
    const int revoked = SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED;
    const int invalid = SSL_R_SSLV3_ALERT_BAD_CERTIFICATE;
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 300);
    assert(cache);
    struct mutual_tls_ticket attempt = {.cache = cache};
    SSL_SESSION *ticket = NULL;
    enum { GOOD_STATUS, REVOKED_LEAF, REVOKED_CA, MISSING_CA, MISSING_LEAF, UNKNOWN,
           EXPIRED, NO_NEXT_UPDATE, WRONG_CERT, WRONG_SIGNER };
    for (int test = GOOD_STATUS; test <= WRONG_SIGNER; test++) {
        write_client_ocsp(issuer_path, root, issuer, root, root_key,
                          test == REVOKED_CA ? V_OCSP_CERTSTATUS_REVOKED : V_OCSP_CERTSTATUS_GOOD,
                          start - 60, start + 120);
        int status = test == REVOKED_LEAF ? V_OCSP_CERTSTATUS_REVOKED :
                     test == UNKNOWN ? V_OCSP_CERTSTATUS_UNKNOWN : V_OCSP_CERTSTATUS_GOOD;
        time_t next = test == EXPIRED ? start - 1 : test == NO_NEXT_UPDATE ? 0 : start + 60;
        write_client_ocsp(leaf_path, issuer, test == WRONG_CERT ? server_leaf : client_leaf,
                          test == WRONG_SIGNER ? client_leaf : issuer, test == WRONG_SIGNER ? client_key : issuer_key,
                          status, start - 60, next);
        policy.ocsp = test == MISSING_LEAF ? paths + 1 : paths;
        policy.ocsp_count = test == MISSING_CA || test == MISSING_LEAF ? 1 : 2;
        int alert = test == GOOD_STATUS ? 0 : test == REVOKED_LEAF || test == REVOKED_CA ? revoked : invalid;
        policy.reject = alert != 0;
        time_t now = time(NULL);
        if (test <= MISSING_CA) {
            policy.file = bundle;
            certificate_peer_checks(server_leaf, issuer, root, client_leaf, 1, seed, 0, client_key, now, &policy);
            policy.file = NULL;
        }
        attempt.offered = ticket;
        SSL_SESSION *fresh = mutual_tls_chain_handshake(direct, root, seed, root, client_leaf,
            client_key, now, issuer, alert, &attempt, &policy);
        if (test == GOOD_STATUS) {
            ticket = fresh;
            assert(ticket && SSL_SESSION_get_ticket_lifetime_hint(ticket) <= 60);
            attempt.offered = ticket;
            attempt.resumed_leaf = client_leaf;
            SSL_SESSION_free(mutual_tls_chain_handshake(direct, root, seed, root, NULL, NULL,
                                                        now, NULL, 0, &attempt, &policy));
            attempt.resumed_leaf = NULL;
            mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key,
                                       start + 61, issuer, invalid, &attempt, &policy);
            // A clean OCSP answer must not override a CRL that revokes the leaf.
            pem = fopen(crl_path, "w");
            assert(pem);
            write_client_crl(pem, root, root_key, NULL, start - 60, start + 120);
            write_client_crl(pem, issuer, issuer_key, client_leaf, start - 60, start + 120);
            assert(!fclose(pem));
            policy.crl = crl_path;
            mutual_tls_chain_handshake(direct, root, seed, root, client_leaf, client_key,
                                       now, issuer, revoked, &attempt, &policy);
            policy.crl = NULL;
            assert(!unlink(crl_path));
        } else {
            assert(!fresh);
        }
    }
    SSL_SESSION_free(ticket);
    bhash_tls13_server_sessions_free(cache);
    assert(!unlink(issuer_path) && !unlink(leaf_path) && !unlink(bundle) && !rmdir(folder));
    puts("Bhash mTLS OCSP passed with both clients, including revocation, CRL policy and ticket expiry");
}

static SSL_SESSION *sni_handshake(SSL_CTX *ctx, bhash_tls13_sni_config sites,
                                  bhash_tls13_server_sessions cache, const char *name,
                                  X509 *expected, SSL_SESSION *offered, int reused, int retry,
                                  const char *staple)
{
    unsigned char entropy[64];
    random_bytes(entropy, sizeof(entropy));
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    bhash_tls13 server = bhash_tls13_server_new_sni(sites, (uintptr_t)entropy, input, output);
    assert(server && bhash_tls13_server_enable_resumption(server, cache));
    const uintptr_t files[] = {(uintptr_t)"unused.der"};
    assert(!bhash_tls13_server_set_ocsp_files(server, (uintptr_t)files, 1));
    SSL *client = SSL_new(ctx);
    assert(client);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_connect_state(client);
    assert(SSL_set1_groups_list(client, retry ? "*P-256:X25519" : "X25519"));
    if (name)
        assert(SSL_set_tlsext_host_name(client, name));
    if (staple)
        assert(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    assert(SSL_set1_host(client, name ? name : "server.example.test"));
    if (offered) {
        SSL_SESSION *copy = SSL_SESSION_dup(offered);
        assert(copy && SSL_set_session(client, copy));
        SSL_SESSION_free(copy);
    }
    int result = SSL_do_handshake(client);
    assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
    feed_server(SSL_get_wbio(client), input);
    int64_t status = bhash_tls13_step(server);
    if (retry) {
        assert(status == 0);
        status = retry_server_flight(client, server, input, output, 0);
    }
    SSL_SESSION *ticket = NULL;
    if (!expected) {
        unsigned char alert[7];
        assert(status == BHASH_TLS13_ERROR);
        assert(bhash_bio_read(output, (uintptr_t)alert, sizeof(alert)) == sizeof(alert));
        assert(alert[0] == 21 && alert[5] == 2 && alert[6] == (staple ? 113 : SSL_AD_UNRECOGNIZED_NAME));
        assert(BIO_write(SSL_get_rbio(client), alert, sizeof(alert)) == sizeof(alert));
        result = SSL_do_handshake(client);
        assert(result < 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
        ERR_clear_error();
    } else {
        assert(status == 0);
        drain_client(output, SSL_get_rbio(client));
        result = SSL_do_handshake(client);
        if (result != 1) {
            fprintf(stderr, "SNI handshake for %s failed, retry %d, expected reuse %d\n",
                    name ? name : "(default)", retry, reused);
            ERR_print_errors_fp(stderr);
        }
        assert(result == 1 && SSL_get_verify_result(client) == X509_V_OK);
        assert(SSL_session_reused(client) == reused);
        assert(X509_cmp(SSL_get0_peer_certificate(client), expected) == 0);
        if (!reused)
            check_server_staple(client, staple);
        feed_server(SSL_get_wbio(client), input);
        assert(bhash_tls13_step(server) == 1);
        drain_client(output, SSL_get_rbio(client));
        unsigned char byte;
        result = SSL_read(client, &byte, 1);
        assert(result == -1 && SSL_get_error(client, result) == SSL_ERROR_WANT_READ);
        ticket = SSL_get1_session(client);
        assert(ticket && SSL_SESSION_has_ticket(ticket));
        if (staple)
            assert(SSL_SESSION_get_ticket_lifetime_hint(ticket) <= 120);
        exchange_application_data(server, input, output, client, reused);
    }
    SSL_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(input);
    bhash_bio_free(output);
    return ticket;
}

static void sni_staple_checks(SSL_CTX *ctx, const bhash_tls13_sni_site *entries, X509 *anchor,
                             EVP_PKEY *root_key, X509 *direct, X509 *rsa, X509 *ec)
{
    char first[] = "build/sni-first.XXXXXX", second[] = "build/sni-second.XXXXXX";
    int fd = mkstemp(first);
    assert(fd >= 0 && !close(fd));
    fd = mkstemp(second);
    assert(fd >= 0 && !close(fd));
    time_t now = time(NULL);
    write_client_ocsp(first, anchor, direct, anchor, root_key, V_OCSP_CERTSTATUS_GOOD, now - 30, now + 60);
    write_client_ocsp(second, anchor, rsa, anchor, root_key, V_OCSP_CERTSTATUS_GOOD, now - 30, now + 120);
    unsigned char *root = NULL;
    int length = i2d_X509(anchor, &root);
    assert(length > 0);
    const uintptr_t paths[] = {(uintptr_t)first, (uintptr_t)second};
    bhash_tls13_sni_ocsp ocsp[] = {
        {paths, 1, (uintptr_t)root, length},
        {paths + 1, 1, (uintptr_t)root, length},
        {0}
    };
    ocsp[1].response_files = paths;
    assert(!bhash_tls13_sni_config_new_with_ocsp(entries, ocsp, 3));
    ocsp[1].response_files = paths + 1;
    bhash_tls13_sni_config sites = bhash_tls13_sni_config_new_with_ocsp(entries, ocsp, 3);
    assert(sites);
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(8, 300);
    assert(cache);
    SSL_SESSION *ticket = sni_handshake(ctx, sites, cache, NULL, direct, NULL, 0, 0, first);
    assert(SSL_SESSION_get_ticket_lifetime_hint(ticket) <= 60);
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "OTHER.example.test", rsa, ticket, 0, 1, second));
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "ec.example.test", ec, NULL, 0, 0, NULL));
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "server.example.test", direct, NULL, 0, 0, NULL));
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, NULL, direct, ticket, 1, 0, first));
    SSL_SESSION_free(ticket);
    ticket = sni_handshake(ctx, sites, cache, "other.example.test", rsa, NULL, 0, 0, second);
    write_client_ocsp(second, anchor, rsa, anchor, root_key, V_OCSP_CERTSTATUS_GOOD, now - 15, now + 90);
    bhash_tls13_sni_config updated = bhash_tls13_sni_config_new_with_ocsp(entries, ocsp, 3);
    assert(updated);
    SSL_SESSION_free(sni_handshake(ctx, updated, cache, "other.example.test", rsa, ticket, 0, 0, second));
    SSL_SESSION_free(ticket);
    bhash_tls13_sni_config_free(updated);
    write_client_ocsp(second, anchor, rsa, anchor, root_key, V_OCSP_CERTSTATUS_REVOKED, now - 30, now + 60);
    assert(!bhash_tls13_sni_config_new_with_ocsp(entries, ocsp, 3));
    write_client_ocsp(second, anchor, rsa, anchor, root_key, V_OCSP_CERTSTATUS_GOOD, now - 60, now - 1);
    assert(!bhash_tls13_sni_config_new_with_ocsp(entries, ocsp, 3));
#ifdef BHASH_TEST_WRAP_SYSCALL
    clock_offset = 61;
    assert(!sni_handshake(ctx, sites, cache, NULL, NULL, NULL, 0, 0, first));
    clock_offset = 0;
#endif
    bhash_tls13_server_sessions_free(cache);
    bhash_tls13_sni_config_free(sites);
    OPENSSL_free(root);
    assert(!unlink(first) && !unlink(second));
    puts("SNI OCSP staples passed with OpenSSL, including retry, expiry and ticket isolation");
}

static void sni_checks(X509 *anchor, EVP_PKEY *root_key, X509 *direct, const unsigned char *seed,
                       EVP_PKEY *rsa_key, time_t now)
{
    EVP_PKEY *ec_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    assert(ec_key);
    X509 *rsa = make_cert(rsa_key, anchor, root_key, 90, now - 3600, now + 3600,
                          "DNS:other.example.test", "serverAuth");
    X509 *ec = make_cert(ec_key, anchor, root_key, 91, now - 3600, now + 3600,
                         "DNS:ec.example.test", "serverAuth");
    X509 *leaves[] = {direct, rsa, ec};
    bhash_tls13_der_certificate chains[3];
    for (int i = 0; i < 3; i++) {
        unsigned char *der = NULL;
        int length = i2d_X509(leaves[i], &der);
        assert(length > 0);
        chains[i] = (bhash_tls13_der_certificate){(uintptr_t)der, length};
    }
    unsigned char *rsa_der = NULL, *ec_der = NULL;
    int rsa_size = i2d_PrivateKey(rsa_key, &rsa_der);
    int ec_size = i2d_PrivateKey(ec_key, &ec_der);
    assert(rsa_size > 0 && ec_size > 0);
    bhash_tls13_sni_site entries[] = {
        {(uintptr_t)"server.example.test", 19, &chains[0], 1, (uintptr_t)seed, 32, BHASH_TLS13_SNI_ED25519},
        {(uintptr_t)"other.example.test", 18, &chains[1], 1, (uintptr_t)rsa_der, rsa_size, BHASH_TLS13_SNI_RSA},
        {(uintptr_t)"ec.example.test", 15, &chains[2], 1, (uintptr_t)ec_der, ec_size, BHASH_TLS13_SNI_P256}
    };
    assert(!bhash_tls13_sni_config_new(entries, 0));
    assert(!bhash_tls13_sni_config_new(entries, 257));
    bhash_tls13_sni_site duplicate[] = {entries[0], entries[0]};
    duplicate[1].dns_name = (uintptr_t)"SERVER.example.test";
    assert(!bhash_tls13_sni_config_new(duplicate, 2));
    duplicate[1] = entries[1];
    duplicate[1].dns_name = (uintptr_t)"wrong.example.test";
    assert(!bhash_tls13_sni_config_new(duplicate, 2));
    duplicate[1] = entries[1];
    duplicate[1].key = (uintptr_t)ec_der;
    duplicate[1].key_length = ec_size;
    assert(!bhash_tls13_sni_config_new(duplicate, 2));
    bhash_tls13_sni_config sites = bhash_tls13_sni_config_new(entries, 3);
    assert(sites);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    assert(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    assert(SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), anchor));
    sni_staple_checks(ctx, entries, anchor, root_key, direct, rsa, ec);
    for (int i = 0; i < 3; i++)
        OPENSSL_free((void *)chains[i].der);
    OPENSSL_clear_free(rsa_der, rsa_size);
    OPENSSL_clear_free(ec_der, ec_size);
    bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(8, 180);
    assert(cache);
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, NULL, direct, NULL, 0, 0, NULL));
    SSL_SESSION *ticket = sni_handshake(ctx, sites, cache, "OTHER.example.test", rsa, NULL, 0, 1, NULL);
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "ec.example.test", ec, ticket, 0, 0, NULL));
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "OTHER.example.test", rsa, ticket, 1, 0, NULL));
    SSL_SESSION_free(ticket);
    assert(!sni_handshake(ctx, sites, cache, "unknown.example.test", NULL, NULL, 0, 0, NULL));
    SSL_SESSION_free(sni_handshake(ctx, sites, cache, "server.example.test", direct, NULL, 0, 0, NULL));
    bhash_tls13_server_sessions_free(cache);
    bhash_tls13_sni_config_free(sites);
    SSL_CTX_free(ctx);
    X509_free(rsa);
    X509_free(ec);
    EVP_PKEY_free(ec_key);
    puts("SNI OpenSSL clients verified Ed25519, RSA and P-256 sites, retry, unknown names and ticket isolation");
}

static void x509_server_checks(int native_only)
{
    time_t now = time(NULL);
    assert(now != (time_t)-1);
    p256_checks(now);
    const char *san = "DNS:server.example.test";
    unsigned char seed[32];
    random_bytes(seed, sizeof(seed));
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, sizeof(seed));
    unsigned char ca_seed[32];
    random_bytes(ca_seed, sizeof(ca_seed));
    EVP_PKEY *ed_ca_key = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, ca_seed, sizeof(ca_seed));
    OPENSSL_cleanse(ca_seed, sizeof(ca_seed));
    EVP_PKEY *root_key = rsa_key(2048);
    EVP_PKEY *issuer_key = rsa_key(2048);
    assert(key && ed_ca_key && root_key && issuer_key);

    X509 *anchor = make_cert(root_key, NULL, root_key, 20, now - 86400, now + 86400, NULL, NULL);
    replace_extension(anchor, anchor, NID_basic_constraints, "critical,CA:TRUE,pathlen:1");
    replace_extension(anchor, anchor, NID_key_usage, "critical,keyCertSign,cRLSign");
    assert(X509_sign(anchor, root_key, EVP_sha256()) > 0);
    X509 *issuer = make_cert(issuer_key, anchor, root_key, 21, now - 7200, now + 7200, NULL, NULL);
    X509_NAME *name = X509_NAME_new();
    const unsigned char common_name[] = "Bhash issuing CA";
    assert(name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, common_name, -1, -1, 0) == 1);
    assert(X509_set_subject_name(issuer, name) == 1);
    X509_NAME_free(name);
    replace_extension(issuer, anchor, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    replace_extension(issuer, anchor, NID_key_usage, "critical,keyCertSign,cRLSign");
    assert(X509_sign(issuer, root_key, EVP_sha256()) > 0);
    X509 *leaf = make_cert(key, issuer, issuer_key, 22, now - 3600, now + 3600, san, "serverAuth");
    X509 *direct = make_cert(key, anchor, root_key, 23, now - 3600, now + 3600, san, "serverAuth");
    X509 *untrusted = make_cert(issuer_key, NULL, issuer_key, 24, now - 86400, now + 86400, NULL, NULL);
    X509 *ed_anchor = make_cert(ed_ca_key, NULL, ed_ca_key, 25,
                                now - 86400, now + 86400, NULL, NULL);
    X509 *ed_leaf = make_cert(key, ed_anchor, ed_ca_key, 26,
                              now - 3600, now + 3600, san, "serverAuth");
    X509 *tcp_rsa_leaf = make_cert(issuer_key, anchor, root_key, 62,
                                   now - 3600, now + 3600, san, "serverAuth");

    x509_server_handshake(leaf, issuer, anchor, seed, 0, X509_SERVER_OK, 1, NULL);
    x509_server_handshake(direct, NULL, anchor, seed, 0, X509_SERVER_OK, 0, NULL);
    x509_server_handshake(direct, NULL, anchor, seed, 0, X509_SERVER_RETRY, 0, NULL);
    rsa_server_checks(issuer, anchor, issuer_key, root_key, now);
    sni_checks(anchor, root_key, direct, seed, issuer_key, now);
    X509 *client_leaf = make_cert(issuer_key, anchor, root_key, 65, now - 3600, now + 3600,
                                  NULL, "clientAuth");
    certificate_peer_checks(leaf, issuer, anchor, client_leaf, 0, seed, 0, issuer_key, now, NULL);
    X509_free(client_leaf);
    EVP_PKEY *ed_client_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    assert(ed_client_key);
    X509 *rsa_issued = make_cert(ed_client_key, anchor, root_key, 69, now - 3600, now + 900, NULL, "clientAuth");
    X509 *ed_issued = make_cert(ed_client_key, ed_anchor, ed_ca_key, 70, now - 3600, now + 900, NULL, "clientAuth");
    certificate_peer_checks(leaf, issuer, anchor, rsa_issued, 0, seed, 0, ed_client_key, now, NULL);
    certificate_peer_checks(ed_leaf, ed_anchor, ed_anchor, ed_issued, 0, seed, 0, ed_client_key, now, NULL);
    puts("Bhash peer Ed25519 mTLS passed with RSA and Ed25519 issuers, retry and resumption");
    if (native_only) {
        mutual_tls_handshake(direct, anchor, seed, anchor, rsa_issued, ed_client_key, now, 0, 0, NULL);
        mutual_tls_handshake(direct, anchor, seed, ed_anchor, ed_issued, ed_client_key, now, 1, 0, NULL);
        X509 *wrong_purpose = make_cert(ed_client_key, ed_anchor, ed_ca_key, 71,
                                        now - 3600, now + 900, NULL, "serverAuth");
        mutual_tls_handshake(direct, anchor, seed, ed_anchor, wrong_purpose, ed_client_key, now, 0,
                             SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL);
        X509_free(wrong_purpose);
        X509 *bad_signature = X509_dup(ed_issued);
        assert(bad_signature && X509_sign(bad_signature, key, NULL) > 0);
        mutual_tls_handshake(direct, anchor, seed, ed_anchor, bad_signature, ed_client_key, now, 0,
                             SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL);
        X509_free(bad_signature);
        puts("OpenSSL Ed25519 client mTLS and rejection checks passed against Bhash");
    }
    X509_free(ed_issued);
    X509_free(rsa_issued);
    const char *dns = "server.example.test";
    cert_chain_handshake("Ed25519 leaf with RSA issuer", anchor, leaf, key, dns, now, issuer, 0, 1, 17);
    cert_chain_handshake("Ed25519 root and leaf", ed_anchor, ed_leaf, key, dns, now, NULL, 0, 1, 17);
    X509 *ed_issuer = make_cert(ed_ca_key, anchor, root_key, 66, now - 7200, now + 7200, NULL, NULL);
    assert(X509_set_subject_name(ed_issuer, X509_get_subject_name(issuer)) == 1);
    replace_extension(ed_issuer, anchor, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    replace_extension(ed_issuer, anchor, NID_key_usage, "critical,keyCertSign,cRLSign");
    assert(X509_sign(ed_issuer, root_key, EVP_sha256()) > 0);
    X509 *mixed = make_cert(key, ed_issuer, ed_ca_key, 67, now - 3600, now + 3600, san, "serverAuth");
    cert_chain_handshake("Ed25519 intermediate under RSA root", anchor, mixed, key, dns,
                         now, ed_issuer, 0, 1, 17);
    X509 *mixed_client = make_cert(ed_client_key, ed_issuer, ed_ca_key, 72,
                                   now - 3600, now + 900, NULL, "clientAuth");
    client_auth_handshake(anchor, ed_issuer, mixed, key, mixed_client, ed_client_key, now, AUTH_RETRY);
    EVP_PKEY *rsa_client_key = rsa_key(2048);
    X509 *rsa_client = make_cert(rsa_client_key, issuer, issuer_key, 74, now - 3600, now + 900, NULL, "clientAuth");
    certificate_peer_checks(leaf, issuer, anchor, rsa_client, 1, seed, 0, rsa_client_key, now, NULL);
    certificate_peer_checks(mixed, ed_issuer, anchor, mixed_client, 1, seed, 0, ed_client_key, now, NULL);
    stapling_checks(direct, leaf, issuer, anchor, root_key, issuer_key, key, seed, rsa_client, rsa_client_key);
    client_ocsp_checks(leaf, issuer, anchor, root_key, issuer_key, key, seed, rsa_client, rsa_client_key);
    client_ocsp_checks(mixed, ed_issuer, anchor, root_key, ed_ca_key, key, seed, mixed_client, ed_client_key);
    direct_server_crl_checks(direct, anchor, root_key, key, now);
    client_crl_checks(leaf, issuer, anchor, root_key, issuer_key, key, seed, rsa_client, rsa_client_key, now);
    client_crl_checks(mixed, ed_issuer, anchor, root_key, ed_ca_key, key, seed, mixed_client, ed_client_key, now);
    if (native_only) {
        server_ocsp_checks(direct, leaf, seed, anchor, root_key, issuer, issuer_key, rsa_client, rsa_client_key);
        server_ocsp_checks(direct, mixed, seed, anchor, root_key, ed_issuer, ed_ca_key, mixed_client, ed_client_key);
        server_crl_checks(direct, leaf, seed, anchor, root_key, issuer, issuer_key, rsa_client, rsa_client_key, now);
        server_crl_checks(direct, mixed, seed, anchor, root_key, ed_issuer, ed_ca_key, mixed_client, ed_client_key, now);
        server_trust_checks(direct, leaf, issuer, anchor, untrusted, seed, rsa_client, rsa_client_key, now);
        server_trust_checks(direct, mixed, ed_issuer, anchor, untrusted, seed, mixed_client, ed_client_key, now);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, rsa_client, rsa_client_key, now, issuer, 0, NULL, NULL);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, ed_issuer, 0, NULL, NULL);
        const int bad_cert = SSL_R_SSLV3_ALERT_BAD_CERTIFICATE;
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, NULL, bad_cert, NULL, NULL);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, issuer, bad_cert, NULL, NULL);
        mutual_tls_chain_handshake(direct, anchor, seed, untrusted, mixed_client, ed_client_key, now, ed_issuer, bad_cert, NULL, NULL);
        X509 *invalid_issuer = X509_dup(ed_issuer);
        assert(invalid_issuer && X509_sign(invalid_issuer, issuer_key, EVP_sha256()) > 0);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, invalid_issuer, bad_cert, NULL, NULL);
        X509_free(invalid_issuer);
        invalid_issuer = X509_dup(ed_issuer);
        assert(invalid_issuer);
        add_extension(invalid_issuer, anchor, NID_ext_key_usage, "serverAuth");
        assert(X509_sign(invalid_issuer, root_key, EVP_sha256()) > 0);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, invalid_issuer, bad_cert, NULL, NULL);
        X509_free(invalid_issuer);
        invalid_issuer = X509_dup(ed_issuer);
        assert(invalid_issuer);
        replace_extension(invalid_issuer, anchor, NID_key_usage, "critical,digitalSignature");
        assert(X509_sign(invalid_issuer, root_key, EVP_sha256()) > 0);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, invalid_issuer, bad_cert, NULL, NULL);
        X509_free(invalid_issuer);
        X509 *limited_root = X509_dup(anchor);
        assert(limited_root);
        replace_extension(limited_root, limited_root, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
        assert(X509_sign(limited_root, root_key, EVP_sha256()) > 0);
        mutual_tls_chain_handshake(direct, anchor, seed, limited_root, mixed_client, ed_client_key, now, ed_issuer, bad_cert, NULL, NULL);
        X509_free(limited_root);
        X509 *short_issuer = X509_dup(ed_issuer);
        assert(short_issuer && ASN1_TIME_set(X509_getm_notAfter(short_issuer), now + 120));
        assert(X509_sign(short_issuer, root_key, EVP_sha256()) > 0);
        bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(4, 3600);
        assert(cache);
        struct mutual_tls_ticket attempt = {.cache = cache};
        SSL_SESSION *ticket = mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client,
                                                          ed_client_key, now, short_issuer, 0, &attempt, NULL);
        assert(ticket && SSL_SESSION_get_ticket_lifetime_hint(ticket) <= 120);
        SSL_SESSION_free(ticket);
        bhash_tls13_server_sessions_free(cache);
        mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key,
                                   now + 121, short_issuer, bad_cert, NULL, NULL);
        X509_free(short_issuer);
        puts("OpenSSL client RSA and Ed25519 intermediate mTLS, trust, purpose, path length and expiry passed");
    }
#ifdef BHASH_TEST_WRAP_SYSCALL
    char fixture[] = "build/client-system.XXXXXX";
    int fd = mkstemp(fixture);
    assert(fd >= 0);
    FILE *pem = fdopen(fd, "w");
    assert(pem && PEM_write_X509(pem, anchor) && fclose(pem) == 0);
    system_ca_fixture = fixture;
    const struct ca_locations system = {0};
    certificate_peer_checks(leaf, issuer, anchor, rsa_client, 1, seed, 0, rsa_client_key, now, &system);
    mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, ed_issuer,
                               0, NULL, &system);
    system_ca_fixture = NULL;
    assert(unlink(fixture) == 0);
    mutual_tls_chain_handshake(direct, anchor, seed, anchor, mixed_client, ed_client_key, now, ed_issuer,
                               SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, NULL, &system);
    puts("Bhash server mTLS system trust and untrusted root rejection passed");
#endif
    X509_free(rsa_client);
    EVP_PKEY_free(rsa_client_key);
    puts("Bhash peer RSA and Ed25519 intermediate mTLS, retry and resumption passed");
    X509_free(mixed_client);
    EVP_PKEY_free(ed_client_key);
    X509_free(mixed);
    X509_free(ed_issuer);
    cert_chain_handshake("Ed25519 hostname mismatch", anchor, direct, key, "wrong.example.test",
                         now, NULL, 0, 0, 17);
    cert_chain_handshake("Ed25519 untrusted chain", untrusted, leaf, key, dns, now, issuer, 0, 0, 17);
    X509 *invalid = X509_dup(ed_leaf);
    assert(invalid && X509_sign(invalid, key, NULL) > 0);
    cert_chain_handshake("Ed25519 invalid issuer signature", ed_anchor, invalid, key, dns, now, NULL, 0, 0, 17);
    X509_free(invalid);
    puts("Bhash TLS 1.3 Ed25519 verification passed with Bhash and OpenSSL servers");
    if (native_only) {
        tcp_bio_checks();
        tcp_nonblocking_bio_checks();
        tcp_connect_failure_checks();
        tcp_ipv6_checks();
        loopback_tls_round(tcp_rsa_leaf, anchor, issuer_key, seed, now, 0, 0, 0);
        loopback_tls_round(direct, anchor, key, seed, now, 1, 0, 0);
        loopback_tls_round(tcp_rsa_leaf, anchor, issuer_key, seed, now, 0, 0, 1);
        loopback_tls_round(direct, anchor, key, seed, now, 1, 0, 1);
        loopback_tls_round(tcp_rsa_leaf, anchor, issuer_key, seed, now, 0, 1, 1);
        puts("OpenSSL loopback TLS 1.3 passed with Bhash TCP connect, listen and accept");
        epoll_loopback_checks(direct, tcp_rsa_leaf, anchor, issuer_key, seed, now);
        X509 *client_ca = make_cert(issuer_key, NULL, issuer_key, 60, now - 3600, now + 3600, NULL, NULL);
        X509 *client = make_cert(root_key, client_ca, issuer_key, 61, now - 3600, now + 3600, NULL, "clientAuth");
        stateless_ticket_rotation_checks(direct, anchor, seed, client_ca, client, root_key, now);
        X509_free(client);
        X509_free(client_ca);
    } else {
#ifdef BHASH_TEST_WRAP_SYSCALL
        // Force short send and receive results across TLS headers and bodies.
        limit_tcp_transfer = 257;
        tcp_interrupt_once = 1;
        tcp_inject_wants = 1;
        assert(loopback_tls_round(tcp_rsa_leaf, anchor, issuer_key, seed, now, 0, 0, 1) == 3u);
        assert(loopback_tls_round(direct, anchor, key, seed, now, 1, 0, 1) == 3u);
        assert(!tcp_interrupt_once);
        epoll_loopback_checks(direct, tcp_rsa_leaf, anchor, issuer_key, seed, now);
        limit_tcp_transfer = 0;
        tcp_inject_wants = 0;
        puts("TCP BIO WANT_READ and WANT_WRITE retries, fragmented records, short sends, and EINTR passed");
        epoll_timeout_loopback_checks(direct, tcp_rsa_leaf, anchor, issuer_key, seed, now);
        epoll_drain_loopback_checks(tcp_rsa_leaf, anchor, issuer_key, seed, now);
#endif
        stateless_server_checks(direct, anchor, seed);
        x509_server_handshake(ed_leaf, NULL, ed_anchor, seed, 0, X509_SERVER_OK, 0, NULL);
        x509_server_handshake(leaf, issuer, anchor, seed, 0, X509_SERVER_WRONG_HOST, 1, NULL);
        x509_server_handshake(leaf, issuer, untrusted, seed, 0, X509_SERVER_UNTRUSTED, 0, NULL);
        x509_server_handshake(leaf, issuer, anchor, seed, 0, X509_SERVER_MISSING_ISSUER, 0, NULL);
        x509_server_handshake(direct, NULL, anchor, seed, 0, X509_SERVER_NO_SIGNATURE, 0, NULL);
        X509 *rotated = make_cert(key, anchor, root_key, 27, now - 3600, now + 3600, san, "serverAuth");
        bhash_tls13_server_sessions cache = bhash_tls13_server_sessions_new(8, 120);
        assert(cache);
        SSL_SESSION *unauthenticated = ticket_server_checks(direct, rotated, anchor, seed, cache);
        X509_free(rotated);
        mutual_tls_checks(direct, anchor, untrusted, issuer_key, seed, now, cache, unauthenticated);
        SSL_SESSION_free(unauthenticated);
        bhash_tls13_server_sessions_free(cache);
    }

    OPENSSL_cleanse(seed, sizeof(seed));
    X509_free(tcp_rsa_leaf);
    X509_free(ed_leaf);
    X509_free(ed_anchor);
    X509_free(untrusted);
    X509_free(direct);
    X509_free(leaf);
    X509_free(issuer);
    X509_free(anchor);
    EVP_PKEY_free(issuer_key);
    EVP_PKEY_free(root_key);
    EVP_PKEY_free(ed_ca_key);
    EVP_PKEY_free(key);
}

int main(int argc, char **argv)
{
    assert(OPENSSL_version_major() == 3 && OPENSSL_version_minor() == 5);
    if (argc == 2 && strcmp(argv[1], "--native") == 0) {
        handshake(32, 17, GOOD, 0, 1);
        server_handshake(SERVER_OK, 32, 1);
        x509_server_checks(1);
        printf("Production archive PSK, X.509, mTLS resumption and 0-RTT passed against %s\n",
               OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    assert(argc == 1);
#ifdef BHASH_TEST_WRAP_SYSCALL
    kernel_failure_checks();
#endif
    handshake(1, 1, GOOD, 1, 0);
    handshake(32, 17, GOOD, 0, 1);
    handshake(128, 4096, GOOD, 1, 0);
    handshake(32, 1, ALTERED_SERVER_FLIGHT, 1, 0);
    handshake(32, 4096, WRONG_PSK, 0, 0);
    handshake(32, 19, ALTERED_APPLICATION_RECORD, 0, 0);
    handshake(32, 17, CLIENT_GROUP_RETRY, 1, 1);
    handshake(32, 17, CLIENT_REPEATED_RETRY, 0, 0);
    printf("TLS 1.3 PSK-DHE handshake and rejection tests passed against %s\n",
           OpenSSL_version(OPENSSL_VERSION));
    certificate_checks();
    printf("TLS 1.3 direct and intermediate CA, trust store and rejection tests passed against %s\n",
           OpenSSL_version(OPENSSL_VERSION));
    puts("TLS 1.3 application data, KeyUpdate, and close_notify interoperability passed");
    puts("TLS 1.3 session resumption, replacement tickets, expiry, and rejection tests passed");
    puts("TLS 1.3 0-RTT acceptance, rejection, and byte limit tests passed");
    server_handshake(SERVER_OK, 1, 1);
    server_handshake(SERVER_OK, 128, 0);
    server_handshake(SERVER_BAD_IDENTITY, 32, 1);
    server_handshake(SERVER_BAD_PSK, 32, 0);
    server_handshake(SERVER_NO_X25519, 32, 0);
    server_handshake(SERVER_BAD_FINISHED, 32, 1);
    server_handshake(SERVER_RETRY, 32, 1);
    server_handshake(SERVER_RETRY_CHANGED_HELLO, 32, 1);
    server_handshake(SERVER_RETRY_BAD_PSK, 32, 0);
    printf("Bhash TLS 1.3 PSK-DHE server and application data passed against %s\n",
           OpenSSL_version(OPENSSL_VERSION));
    x509_server_checks(0);
    printf("Bhash TLS 1.3 X.509 server and certificate rejection tests passed against %s\n",
           OpenSSL_version(OPENSSL_VERSION));
    printf("Bhash TLS 1.3 server ticket resumption and fallback passed against %s\n",
           OpenSSL_version(OPENSSL_VERSION));
    puts("Bhash TLS 1.3 server 0-RTT acceptance, rejection, and byte limit passed");
    puts("Bhash TLS 1.3 mutual certificate authentication and rejection tests passed");
    puts("Bhash TLS 1.3 mTLS ticket resumption, client identity, and trust scope passed");
    puts("Bhash TLS 1.3 mTLS 0-RTT identity, exact replay, and rejection tests passed");
    puts("Bhash TLS 1.3 post-handshake client certificate authentication passed");
    puts("Bhash TLS 1.3 post-authentication tickets, identity, and expiry passed");
    puts("Bhash TLS 1.3 post-authentication 0-RTT identity, exact replay, and rejection tests passed");
    puts("Bhash TLS 1.3 HelloRetryRequest, retry binders, and early-data rejection passed");
    puts("Bhash TLS 1.3 client group and cookie recovery, retry binders, and early-data rejection passed");
    puts("Bhash TLS 1.3 stateless retry cookies, new-handle recovery, and rejection passed");
}
