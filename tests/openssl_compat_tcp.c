#include <bhashopenssl.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <bcrypt.h>
#else
#include <sys/socket.h>
#include <sys/random.h>
#endif

int open_loopback(int port) {
    bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4, .port = port};
    int64_t fd = -1;
    clock_t start = clock();
    if (port) {
        int64_t status = bhash_tcp_connect(&endpoint, &fd);
        while (status == BHASH_TCP_WANT_WRITE && clock() - start < 10 * CLOCKS_PER_SEC)
            status = bhash_tcp_connect_finish(fd);
        if (status != 1) {
            if (fd >= 0) bhash_tcp_close(fd);
            return -1;
        }
    } else {
        int64_t listener = bhash_tcp_listen(&endpoint, 1);
        if (listener < 0) return -1;
        printf("%d\n", (int)bhash_tcp_local_port(listener));
        fflush(stdout);
        fd = listener;
    }
    if (fd > INT_MAX) {
        bhash_tcp_close(fd);
        return -1;
    }
    return (int)fd;
}

int accept_loopback(int listener) {
    clock_t start = clock();
    int64_t fd;
    do { fd = bhash_tcp_accept(listener); }
    while (fd == BHASH_TCP_WANT_READ && clock() - start < 10 * CLOCKS_PER_SEC);
    if (fd > INT_MAX) {
        bhash_tcp_close(fd);
        return -1;
    }
    return (int)fd;
}

void close_loopback(int fd) { bhash_tcp_close(fd); }

void open_loopback_pair(int *client, int *server) {
    bhash_tcp_endpoint local = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    int64_t listener = bhash_tcp_listen(&local, 1);
    assert(listener >= 0 && listener <= INT_MAX);
    int port = (int)bhash_tcp_local_port(listener);
    assert(port > 0);
    *client = open_loopback(port);
    assert(*client >= 0);
    *server = accept_loopback((int)listener);
    assert(*server >= 0);
    bhash_tcp_close(listener);
    const int size = 4096;
    assert(!setsockopt(*client, SOL_SOCKET, SO_SNDBUF, (const char *)&size, sizeof(size)));
    assert(!setsockopt(*server, SOL_SOCKET, SO_RCVBUF, (const char *)&size, sizeof(size)));
}

static size_t fixture(const char *name, unsigned char *data, size_t capacity) {
#ifdef _WIN32
    FILE *file = NULL;
    assert(!fopen_s(&file, name, "rb"));
#else
    FILE *file = fopen(name, "rb");
#endif
    assert(file);
    size_t size = fread(data, 1, capacity, file);
    assert(size && !ferror(file) && feof(file));
    fclose(file);
    return size;
}

static void check_mldsa_identity(const char *profile,
    bhash_tls13 (*create)(uintptr_t, int64_t, uintptr_t, int64_t, uintptr_t, bhash_bio, bhash_bio)) {
    char leaf_path[64], issuer_path[64], key_path[64];
    snprintf(leaf_path, sizeof(leaf_path), "%s-server.der", profile);
    snprintf(issuer_path, sizeof(issuer_path), "%s-issuer.der", profile);
    snprintf(key_path, sizeof(key_path), "%s-server.key", profile);
    unsigned char leaf[8192], issuer[8192], key[8192], entropy[64] = {1};
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, fixture(leaf_path, leaf, sizeof(leaf))},
        {(uintptr_t)issuer, fixture(issuer_path, issuer, sizeof(issuer))}
    };
    bhash_bio view = bhash_bio_new_view((uintptr_t)key, fixture(key_path, key, sizeof(key)));
    bhash_pem pem = bhash_pem_read(view);
    assert(pem);
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    bhash_tls13 server = create((uintptr_t)chain, 2, bhash_pem_data(pem),
        bhash_pem_length(pem), (uintptr_t)entropy, input, output);
    assert(server);
    bhash_tls13_free(server);
    // The leaf still matches the private key, but its issuer signature is invalid.
    leaf[chain[0].length - 1] ^= 1;
    assert(!create((uintptr_t)chain, 2, bhash_pem_data(pem),
        bhash_pem_length(pem), (uintptr_t)entropy, input, output));
    bhash_bio_free(input);
    bhash_bio_free(output);
    bhash_pem_free(pem);
    bhash_bio_free(view);
}
void mldsa_native_test(void) {
    check_mldsa_identity("mldsa44", bhash_tls13_server_new_x509_mldsa44);
    check_mldsa_identity("mldsa65", bhash_tls13_server_new_x509_mldsa65);
    check_mldsa_identity("mldsa87", bhash_tls13_server_new_x509_mldsa87);
}

static void transfer(bhash_bio source, bhash_bio dest, int corrupt) {
    unsigned char wire[8192];
    int64_t size = bhash_bio_read(source, (uintptr_t)wire, sizeof(wire));
    assert(size > 0 && !bhash_bio_pending(source));
    if (corrupt) wire[size - 1] ^= 1;
    assert(bhash_bio_write(dest, (uintptr_t)wire, size) == size);
}

// Locate the first share in the single TLS record by its group and length.
struct kem_profile {
    int group;
    const char *name;
    int client_size, server_size, kem_offset;
    bhash_tls13 (*create)(uintptr_t, uintptr_t, uintptr_t, int64_t, bhash_bio, bhash_bio);
    int64_t (*select_group)(bhash_tls13);
};

static unsigned char *kem_share(unsigned char *wire, int64_t size, int server, const struct kem_profile *v) {
    int length = server ? v->server_size : v->client_size;
    for (int i = 5; i + 4 + length <= size; i++) {
        if (wire[i] == v->group / 256 && wire[i+1] == v->group % 256 && wire[i+2] == length / 256 &&
            wire[i+3] == length % 256) return wire + i + 4;
    }
    return NULL;
}

static void check_illegal_parameter(bhash_bio output) {
    unsigned char alert[7];
    assert(bhash_bio_read(output, (uintptr_t)alert, sizeof(alert)) == sizeof(alert));
    assert(alert[0] == 21 && alert[3] == 0 && alert[4] == 2 && alert[5] == 2 && alert[6] == 47);
}

enum retry_case {
    GROUP_RETRY, COOKIE_ONLY, GROUP_AND_COOKIE, WRONG_GROUP, REPEATED_RETRY,
    CHANGED_HELLO, WRONG_SECOND_GROUP, ALREADY_SHARED, LIST_RETRY, LIST_COOKIE, MULTI_COOKIE
};

static void check_kem_retry(const struct kem_profile *v, const bhash_tls13_der_certificate *chain,
                            bhash_pem pem, enum retry_case test) {
    const char host[] = "server.example.test";
    unsigned char entropy[64] = {1, [32] = 3}, cookie_key[32] = {2}, binding[32] = {3};
    unsigned char wire[8192], original[1665];
    int initial_share = test == COOKIE_ONLY || test == MULTI_COOKIE;
    int cookie = initial_share || test == GROUP_AND_COOKIE || test == LIST_COOKIE;
    int list = test == LIST_RETRY || test == LIST_COOKIE || test == MULTI_COOKIE;
    uint16_t other = v->group == BHASH_TLS13_MLKEM512 ? BHASH_TLS13_MLKEM1024 : BHASH_TLS13_MLKEM512;
    uint16_t extra = v->group == BHASH_TLS13_X25519MLKEM768 ? BHASH_TLS13_MLKEM768 : BHASH_TLS13_X25519MLKEM768;
    uint16_t offered[] = {other, BHASH_TLS13_X25519, v->group, extra};
    uint16_t preferred[] = {BHASH_TLS13_SECP384R1MLKEM1024, v->group, other};
    bhash_bio ci = bhash_bio_new(), co = bhash_bio_new();
    bhash_bio si = bhash_bio_new(), so = bhash_bio_new();
    bhash_tls13 client = list
        ? bhash_tls13_new_x509_shares((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host,
            sizeof(host)-1, ci, co, offered, 4, initial_share ? 15 : 3)
        : bhash_tls13_new_x509_mlkem_ex((uintptr_t)"compat-ca.pem", 0,
        (uintptr_t)host, sizeof(host)-1, ci, co, v->group,
        initial_share ? 0 : BHASH_TLS13_CLIENT_DEFER_KEY_SHARE);
    bhash_tls13 server = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
        bhash_pem_length(pem), (uintptr_t)entropy, si, so);
    assert(client && server);
    if (list) {
        if (preferred[0] == v->group) preferred[0] = BHASH_TLS13_SECP256R1MLKEM768;
        assert(bhash_tls13_server_set_groups(server, preferred, 3));
        assert(!bhash_tls13_server_set_groups(server, NULL, 3));
        assert(!bhash_tls13_server_set_groups(server, preferred, 0));
        assert(!bhash_tls13_server_set_groups(server, preferred, 8));
        uint16_t invalid[] = {other, other};
        assert(!bhash_tls13_server_set_groups(server, invalid, 2));
        invalid[1] = 0xffff;
        assert(!bhash_tls13_server_set_groups(server, invalid, 2));
    } else assert(v->select_group(server));
    if (cookie) assert(bhash_tls13_server_enable_stateless_retry(server, (uintptr_t)cookie_key, (uintptr_t)binding));

    int64_t size = bhash_bio_read(co, (uintptr_t)wire, sizeof(wire));
    unsigned char *share = kem_share(wire, size, 0, v);
    if (initial_share) {
        assert(share && v->client_size <= (int)sizeof(original));
        memcpy(original, share, v->client_size);
    } else {
        assert(!share);
    }
    assert(bhash_bio_write(si, (uintptr_t)wire, size) == size);
    assert(bhash_tls13_step(server) == (cookie ? BHASH_TLS13_RETRY_COOKIE : 0));
    size = bhash_bio_read(so, (uintptr_t)wire, sizeof(wire));
    assert(size >= 61 && wire[0] == 22 && wire[5] == 2 && wire[11] == 0xcf && wire[12] == 0x21);
    if (!initial_share) {
        assert(wire[55] == 0 && wire[56] == 51 && wire[57] == 0 && wire[58] == 2);
        assert((wire[59] << 8 | wire[60]) == v->group);
        if (test == WRONG_GROUP) wire[60] ^= 1;
    }
    if (test == ALREADY_SHARED) {
        // Deliver a valid group request to a client that already sent that share.
        bhash_tls13_free(client);
        client = bhash_tls13_new_x509_shares((uintptr_t)"compat-ca.pem", 0,
            (uintptr_t)host, sizeof(host)-1, ci, co, offered, 4, 15);
        assert(client);
        unsigned char hello[8192];
        assert(bhash_bio_read(co, (uintptr_t)hello, sizeof(hello)) > 0);
    }
    assert(bhash_bio_write(ci, (uintptr_t)wire, size) == size);
    if (test == WRONG_GROUP || test == ALREADY_SHARED) {
        assert(bhash_tls13_step(client) == -1);
        check_illegal_parameter(co);
    } else {
        assert(bhash_tls13_step(client) == 0);
        if (test == REPEATED_RETRY) assert(bhash_bio_write(ci, (uintptr_t)wire, size) == size);
        size = bhash_bio_read(co, (uintptr_t)wire, sizeof(wire));
        share = kem_share(wire, size, 0, v);
        assert(share && wire[5] == 1 && wire[2] == 3);
        if (initial_share) assert(!memcmp(original, share, v->client_size));
        if (test == REPEATED_RETRY) {
            assert(bhash_tls13_step(client) == -1);
        } else {
            if (cookie) {
                bhash_tls13_free(server);
                entropy[0]++;
                server = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
                    bhash_pem_length(pem), (uintptr_t)entropy, si, so);
                assert(server);
                if (list) assert(bhash_tls13_server_set_groups(server, preferred, 3));
                else assert(v->select_group(server));
                assert(bhash_tls13_server_enable_stateless_retry(server, (uintptr_t)cookie_key, (uintptr_t)binding));
            }
            if (test == CHANGED_HELLO) wire[11] ^= 1;
            if (test == WRONG_SECOND_GROUP) share[-3] ^= 1;
            assert(bhash_bio_write(si, (uintptr_t)wire, size) == size);
            if (test == CHANGED_HELLO || test == WRONG_SECOND_GROUP) {
                assert(bhash_tls13_step(server) == -1);
                check_illegal_parameter(so);
            } else {
                assert(bhash_tls13_step(server) == 0);
                transfer(so, ci, 0);
                assert(bhash_tls13_step(client) == 1);
                transfer(co, si, 0);
                assert(bhash_tls13_step(server) == 1);
                assert(bhash_tls13_get_group(client) == v->group && bhash_tls13_get_group(server) == v->group);
            }
        }
    }
    bhash_tls13_free(client);
    bhash_tls13_free(server);
    bhash_bio_free(ci);
    bhash_bio_free(co);
    bhash_bio_free(si);
    bhash_bio_free(so);
}

static void session_entropy(unsigned char entropy[64]);

static void check_kem_session(const struct kem_profile *v, const bhash_tls13_der_certificate *chain,
                              bhash_pem pem, int stateless) {
    const char host[] = "server.example.test";
    unsigned char entropy[64], ticket_key[64], generation[64], hello[8192], original[1665];
    unsigned char payload[1025], received[1024];
    memset(payload, 0xa5, sizeof(payload));
    session_entropy(ticket_key);
    session_entropy(generation);
    bhash_tls13_server_sessions cache = stateless ? 0 : bhash_tls13_server_sessions_new(2, 300);
    bhash_tls13_server_replay_cache replay = stateless
        ? bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation) : 0;
    assert(stateless ? replay != 0 : cache != 0);
    bhash_tls13_session ticket = 0;
    // Full handshake, accepted early data, retry, then policy rejection.
    for (int round = 0; round < 4; ++round) {
        bhash_bio ci = bhash_bio_new(), co = bhash_bio_new();
        bhash_bio si = bhash_bio_new(), so = bhash_bio_new();
        session_entropy(entropy);
        bhash_tls13 server = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
            bhash_pem_length(pem), (uintptr_t)entropy, si, so);
        assert(server && v->select_group(server));
        if (stateless) {
            assert(bhash_tls13_server_enable_stateless_tickets(server, (uintptr_t)ticket_key, 300, replay));
        } else {
            assert(bhash_tls13_server_enable_resumption(server, cache));
        }
        if (round != 3) assert(bhash_tls13_server_set_early_data(server, 1024));
        session_entropy(entropy);
        bhash_tls13 client = ticket ? bhash_tls13_resume_ex(ticket, (uintptr_t)entropy, ci, co,
            BHASH_TLS13_CLIENT_EARLY_DATA | (round == 2 ? BHASH_TLS13_CLIENT_DEFER_KEY_SHARE : 0))
            : v->create((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host, sizeof(host)-1, ci, co);
        assert(client);
        if (round) {
            assert(bhash_tls13_early_status(client) == BHASH_TLS13_EARLY_PENDING);
            assert(bhash_tls13_write_early(client, (uintptr_t)payload, 17) == 17);
            assert(bhash_tls13_write_early(client, (uintptr_t)(payload + 17), sizeof(payload) - 17) == 1007);
            assert(bhash_tls13_write_early(client, (uintptr_t)payload, 1) == 0);
        }
        int64_t length = bhash_bio_read(co, (uintptr_t)hello, sizeof(hello));
        unsigned char *share = kem_share(hello, length, 0, v);
        if (round == 2) {
            assert(!share);
        } else {
            assert(share && v->client_size <= (int)sizeof(original));
            if (round) assert(memcmp(original, share, v->client_size));
            else memcpy(original, share, v->client_size);
        }
        assert(bhash_bio_write(si, (uintptr_t)hello, length) == length);
        assert(bhash_tls13_step(server) == 0);
        assert(bhash_tls13_read_early(server, (uintptr_t)received, sizeof(received)) == (round == 1 ? 1024 : 0));
        if (round == 1) {
            assert(!memcmp(received, payload, sizeof(received)));
            assert(bhash_tls13_early_status(server) == BHASH_TLS13_EARLY_PENDING);
            // A duplicate flight must never release plaintext on another connection.
            bhash_bio ri = bhash_bio_new(), ro = bhash_bio_new();
            session_entropy(entropy);
            bhash_tls13 duplicate = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
                bhash_pem_length(pem), (uintptr_t)entropy, ri, ro);
            assert(duplicate && v->select_group(duplicate));
            if (stateless) {
                assert(bhash_tls13_server_enable_stateless_tickets(duplicate, (uintptr_t)ticket_key, 300, replay));
            } else {
                assert(bhash_tls13_server_enable_resumption(duplicate, cache));
            }
            assert(bhash_tls13_server_set_early_data(duplicate, 1024));
            assert(bhash_bio_write(ri, (uintptr_t)hello, length) == length);
            assert(bhash_tls13_step(duplicate) == 0);
            assert(bhash_tls13_read_early(duplicate, (uintptr_t)received, sizeof(received)) == 0);
            bhash_tls13_free(duplicate);
            bhash_bio_free(ri);
            bhash_bio_free(ro);
        }
        transfer(so, ci, 0);
        if (round == 2) {
            assert(bhash_tls13_step(client) == 0);
            assert(bhash_tls13_write_early(client, (uintptr_t)payload, 1) == BHASH_TLS13_ERROR);
            transfer(co, si, 0);
            assert(bhash_tls13_step(server) == 0);
            transfer(so, ci, 0);
        }
        assert(bhash_tls13_step(client) == 1);
        transfer(co, si, 0);
        assert(bhash_tls13_step(server) == 1);
        int expected = !round ? BHASH_TLS13_EARLY_NOT_OFFERED :
            round == 1 ? BHASH_TLS13_EARLY_ACCEPTED : BHASH_TLS13_EARLY_REJECTED;
        assert(bhash_tls13_early_status(client) == expected && bhash_tls13_early_status(server) == expected);
        assert(bhash_tls13_read_early(server, (uintptr_t)received, sizeof(received)) == 0);
        assert(bhash_tls13_get_group(client) == v->group && bhash_tls13_get_group(server) == v->group);
        assert(bhash_tls13_write(server, (uintptr_t)"ok", 2) == 2);
        transfer(so, ci, 0);
        assert(bhash_tls13_read(client, (uintptr_t)hello, sizeof(hello)) == 2 && !memcmp(hello, "ok", 2));
        bhash_tls13_session_free(ticket);
        ticket = bhash_tls13_take_session(client);
        assert(ticket && bhash_tls13_session_max_early_data(ticket) == (round == 3 ? 0 : 1024));
        bhash_tls13_free(client);
        bhash_tls13_free(server);
        bhash_bio_free(ci);
        bhash_bio_free(co);
        bhash_bio_free(si);
        bhash_bio_free(so);
    }
    bhash_tls13_session_free(ticket);
    bhash_tls13_server_sessions_free(cache);
    bhash_tls13_server_replay_cache_free(replay);
}

static void check_kem(const struct kem_profile *v) {
    int kem_offset = v->kem_offset;
    int pure = v->group == BHASH_TLS13_MLKEM512 || v->group == BHASH_TLS13_MLKEM768 ||
               v->group == BHASH_TLS13_MLKEM1024;
    unsigned char leaf[8192], issuer[8192], key[8192], wire[8192];
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, fixture("compat-leaf.der", leaf, sizeof(leaf))},
        {(uintptr_t)issuer, fixture("compat-issuer.der", issuer, sizeof(issuer))}
    };
    bhash_bio view = bhash_bio_new_view((uintptr_t)key, fixture("compat-key.pem", key, sizeof(key)));
    bhash_pem pem = bhash_pem_read(view);
    assert(pem);
    const char name[] = "server.example.test";
    check_kem_session(v, chain, pem, 0);
    check_kem_session(v, chain, pem, 1);
    printf("%s native cached and stateless 0-RTT, replay and rejection tests passed\n", v->name);
    for (enum retry_case test = GROUP_RETRY; test <= MULTI_COOKIE; ++test)
        check_kem_retry(v, chain, pem, test);
    printf("%s native multiple shares, HelloRetryRequest and cookie tests passed\n", v->name);
    for (int mode = 0; mode < 11; ++mode) {
        // Modes 2, 5, 7, 9 and 10 exercise only the elliptic-curve component.
        if (pure && mode == 2) continue;
        if (!kem_offset && (mode == 5 || mode == 7 || mode == 9 || mode == 10)) continue;
        bhash_bio ci = bhash_bio_new(), co = bhash_bio_new();
        bhash_bio si = bhash_bio_new(), so = bhash_bio_new();
        // Fixed test-only server entropy. The client and encapsulation use OS randomness.
        unsigned char entropy[64] = {1};
        entropy[32] = 3;
        bhash_tls13 client = v->create(
            (uintptr_t)"compat-ca.pem", 0,
            (uintptr_t)name, sizeof(name)-1, ci, co);
        bhash_tls13 server = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
            bhash_pem_length(pem), (uintptr_t)entropy, si, so);
        assert(client && server && !bhash_tls13_get_group(client));
        if (mode != 4) {
            assert(v->select_group(server));
        }
        int64_t size = bhash_bio_read(co, (uintptr_t)wire, sizeof(wire));
        unsigned char *share = kem_share(wire, size, 0, v);
        assert(share);
        if (kem_offset) assert(share[0] == 4);
        if (mode == 1) { // Noncanonical ML-KEM coefficient
            share[kem_offset] = 255;
            share[kem_offset + 1] |= 15;
        }
        if (mode == 2) {
            if (kem_offset) memset(share + 1, 0, kem_offset - 1); // Off-curve coordinates
            else memset(share + 1184, 0, 32);
        }
        if (mode == 5) share[0] = 2; // Compressed point
        if (mode == 6) share[-1]--; // Incorrect share length
        if (mode == 9) memset(share + 1, 255, (kem_offset - 1)/2); // x >= p
        if (mode == 10) share[0] = 0; // Infinity
        assert(bhash_bio_write(si, (uintptr_t)wire, size) == size);
        int64_t result = bhash_tls13_step(server);
        if (mode == 1 || mode == 2 || mode == 4 || mode == 5 || mode == 6 || mode == 9 || mode == 10) {
            assert(result == -1 && !bhash_tls13_get_group(server));
            if (pure && (mode == 1 || mode == 6)) check_illegal_parameter(so);
        } else {
            assert(result == 0);
            size = bhash_bio_read(so, (uintptr_t)wire, sizeof(wire));
            share = kem_share(wire, size, 1, v);
            assert(share);
            if (kem_offset) assert(share[0] == 4);
            if (mode == 3) share[kem_offset] ^= 1;
            if (mode == 7) memset(share + 1, 0, kem_offset - 1);
            if (mode == 8) share[-1]--;
            assert(bhash_bio_write(ci, (uintptr_t)wire, size) == size);
            result = bhash_tls13_step(client);
            if (mode == 3 || mode == 7 || mode == 8) {
                assert(result == -1 && !bhash_tls13_get_group(client));
                if (pure && mode == 8) check_illegal_parameter(co);
            } else {
                assert(result == 1);
                transfer(co, si, 0);
                assert(bhash_tls13_step(server) == 1);
                assert(bhash_tls13_get_group(client) == v->group);
                assert(bhash_tls13_get_group(server) == v->group);
                assert(bhash_tls13_write(client, (uintptr_t)"kem", 3) == 3);
                transfer(co, si, 0);
                assert(bhash_tls13_read(server, (uintptr_t)wire, sizeof(wire)) == 3);
                assert(!memcmp(wire, "kem", 3));
            }
        }
        bhash_tls13_free(client);
        bhash_tls13_free(server);
        bhash_bio_free(ci);
        bhash_bio_free(co);
        bhash_bio_free(si);
        bhash_bio_free(so);
    }
    bhash_pem_free(pem);
    bhash_bio_free(view);
    printf("%s native handshake, key validation and rejection tests passed\n",
           v->name);
}

static const struct kem_profile profiles[] = {
    {BHASH_TLS13_MLKEM512, "MLKEM512", 800, 768, 0,
     bhash_tls13_new_x509_mlkem512, bhash_tls13_server_use_mlkem512},
    {BHASH_TLS13_MLKEM768, "MLKEM768", 1184, 1088, 0,
     bhash_tls13_new_x509_mlkem768, bhash_tls13_server_use_mlkem768},
    {BHASH_TLS13_MLKEM1024, "MLKEM1024", 1568, 1568, 0,
     bhash_tls13_new_x509_mlkem1024, bhash_tls13_server_use_mlkem1024},
    {BHASH_TLS13_X25519MLKEM768, "X25519MLKEM768", 1216, 1120, 0,
     bhash_tls13_new_x509_hybrid, bhash_tls13_server_use_x25519mlkem768},
    {BHASH_TLS13_SECP256R1MLKEM768, "SecP256r1MLKEM768", 1249, 1153, 65,
     bhash_tls13_new_x509_secp256r1mlkem768, bhash_tls13_server_use_secp256r1mlkem768},
    {BHASH_TLS13_SECP384R1MLKEM1024, "SecP384r1MLKEM1024", 1665, 1665, 97,
     bhash_tls13_new_x509_secp384r1mlkem1024, bhash_tls13_server_use_secp384r1mlkem1024}
};

static void session_entropy(unsigned char entropy[64]) {
#ifdef _WIN32
    assert(BCryptGenRandom(NULL, entropy, 64, 2) == 0);
#else
    assert(getrandom(entropy, 64, 0) == 64);
#endif
}

static void session_handshake(bhash_tls13 tls, clock_t start) {
    int64_t result;
    do {
        assert(clock() - start < 15 * CLOCKS_PER_SEC);
        result = bhash_tls13_step(tls);
    } while (result == BHASH_TLS13_WANT_READ || result == BHASH_TLS13_WANT_WRITE || result == 0);
    assert(result == 1);
}

static void session_shutdown(bhash_tls13 tls, clock_t start) {
    int64_t result;
    do {
        assert(clock() - start < 15 * CLOCKS_PER_SEC);
        result = bhash_tls13_shutdown(tls);
    } while (result == BHASH_TLS13_WANT_WRITE);
    assert(result == 1);
}

static void session_exchange(bhash_tls13 tls, int server, int round) {
    const char request[] = "GET / HTTP/1.0\r\n\r\n";
    const char reply[] = "HTTP/1.0 200 OK\r\n\r\nBhash ML-KEM session\n";
    const char *message = server ? reply : request;
    char buffer[32768];
    size_t used = 0;
    int64_t result;
    clock_t start = clock();
    session_handshake(tls, start);
    if (server) {
        const char early[] = "openssl-early";
        int expected = round == 1 ? BHASH_TLS13_EARLY_ACCEPTED :
            round == 2 ? BHASH_TLS13_EARLY_REJECTED : BHASH_TLS13_EARLY_NOT_OFFERED;
        assert(bhash_tls13_early_status(tls) == expected);
        if (round == 1) {
            assert(bhash_tls13_read_early(tls, (uintptr_t)buffer, sizeof(buffer)) == sizeof(early)-1);
            assert(!memcmp(buffer, early, sizeof(early)-1));
        }
        assert(bhash_tls13_read_early(tls, (uintptr_t)buffer, sizeof(buffer)) == 0);
    } else {
        do {
            assert(clock() - start < 15 * CLOCKS_PER_SEC);
            result = bhash_tls13_write(tls, (uintptr_t)message, strlen(message));
        } while (result == BHASH_TLS13_WANT_WRITE);
        assert(result == (int64_t)strlen(message));
    }
    for (;;) {
        assert(used < sizeof(buffer) - 1 && clock() - start < 15 * CLOCKS_PER_SEC);
        result = bhash_tls13_read(tls, (uintptr_t)(buffer + used), sizeof(buffer) - 1 - used);
        if (result == 0 || result == BHASH_TLS13_WANT_READ || result == BHASH_TLS13_WANT_WRITE) continue;
        assert(result > 0);
        used += (size_t)result;
        buffer[used] = 0;
        if (server ? strstr(buffer, "\r\n\r\n") != NULL : strstr(buffer, "</pre></BODY></HTML>") != NULL) break;
    }
    if (server) {
        assert(!memcmp(buffer, "GET /", 5));
        do {
            assert(clock() - start < 15 * CLOCKS_PER_SEC);
            result = bhash_tls13_write(tls, (uintptr_t)message, strlen(message));
        } while (result == BHASH_TLS13_WANT_WRITE);
        assert(result == (int64_t)strlen(message));
    } else {
        assert(!memcmp(buffer, "HTTP/1.0 200", 12));
        assert(strstr(buffer, round ? "Reused, TLSv1.3" : "New, TLSv1.3"));
    }
    session_shutdown(tls, start);
}

static bhash_tls13_session early_client_exchange(bhash_tls13 tls, int resumed) {
    clock_t start = clock();
    if (resumed) {
        const char message[] = "bhash-early";
        int64_t sent;
        do {
            assert(clock() - start < 15 * CLOCKS_PER_SEC);
            sent = bhash_tls13_write_early(tls, (uintptr_t)message, sizeof(message)-1);
        } while (sent == BHASH_TLS13_WANT_WRITE);
        assert(sent == sizeof(message)-1 && bhash_tls13_early_status(tls) == BHASH_TLS13_EARLY_PENDING);
    }
    session_handshake(tls, start);
    assert(bhash_tls13_early_status(tls) == (resumed ? BHASH_TLS13_EARLY_ACCEPTED : BHASH_TLS13_EARLY_NOT_OFFERED));
    bhash_tls13_session ticket = 0;
    while (!(ticket = bhash_tls13_take_session(tls))) {
        unsigned char byte;
        assert(clock() - start < 15 * CLOCKS_PER_SEC);
        int64_t result = bhash_tls13_read(tls, (uintptr_t)&byte, 1);
        if (result != 0 && result != BHASH_TLS13_WANT_READ && result != BHASH_TLS13_WANT_WRITE) {
            fprintf(stderr, "Ticket read after %s handshake returned %d\n", resumed ? "resumed" : "initial", (int)result);
            assert(0);
        }
    }
    assert(bhash_tls13_session_max_early_data(ticket) == 1024);
    session_shutdown(tls, start);
    return ticket;
}

void kem_session_network(int port, const char *group, int early_client, const char *suite, int alpn) {
    const unsigned char protocols[] = "\x08http/1.1";
    const struct kem_profile *v = NULL;
    for (size_t i = 0; i < sizeof(profiles)/sizeof(profiles[0]); i++)
        if (!strcmp(group, profiles[i].name)) v = &profiles[i];
    assert(v);
    const char host[] = "server.example.test";
    unsigned char leaf[8192], issuer[8192], key[8192], entropy[64];
    bhash_tls13_der_certificate chain[2];
    bhash_bio view = 0;
    bhash_pem pem = 0;
    bhash_tls13_server_sessions cache = 0;
    bhash_tls13_server_replay_cache replay = 0;
    unsigned char ticket_key[64], generation[64];
    bhash_tls13_session ticket = 0;
    if (!port) {
        chain[0] = (bhash_tls13_der_certificate){(uintptr_t)leaf, fixture("compat-leaf.der", leaf, sizeof(leaf))};
        chain[1] = (bhash_tls13_der_certificate){(uintptr_t)issuer, fixture("compat-issuer.der", issuer, sizeof(issuer))};
        view = bhash_bio_new_view((uintptr_t)key, fixture("compat-key.pem", key, sizeof(key)));
        pem = bhash_pem_read(view);
        if (!strcmp(suite, "TLS_CHACHA20_POLY1305_SHA256")) {
            cache = bhash_tls13_server_sessions_new(4, 300);
        } else {
            session_entropy(ticket_key);
            session_entropy(generation);
            replay = bhash_tls13_server_replay_cache_new(4, (uintptr_t)generation);
        }
        assert(pem && (cache || replay));
    }
    int listener = port ? -1 : open_loopback(0);
    // A fourth connection attempts to reuse the ticket with a different group.
    int rounds = early_client ? 2 : port ? 3 : 4;
    for (int round = 0; round < rounds; ++round) {
        int fd = port ? open_loopback(port) : accept_loopback(listener);
        assert(fd >= 0);
        bhash_bio bio = bhash_bio_new_tcp(fd, 1);
        assert(bio);
        session_entropy(entropy);
        bhash_tls13 tls;
        if (!port) {
            tls = bhash_tls13_server_new_x509_p256((uintptr_t)chain, 2, bhash_pem_data(pem),
                bhash_pem_length(pem), (uintptr_t)entropy, bio, bio);
            assert(tls && (round == 3 || v->select_group(tls)));
            if (cache) assert(bhash_tls13_server_enable_resumption(tls, cache));
            else assert(bhash_tls13_server_enable_stateless_tickets(tls, (uintptr_t)ticket_key, 300, replay));
            if (alpn) assert(bhash_tls13_server_set_alpn(tls, (uintptr_t)protocols, sizeof(protocols)-1));
            if (round < 2) assert(bhash_tls13_server_set_early_data(tls, 1024));
        } else if (!round) {
            tls = alpn ? bhash_tls13_new_x509_mlkem_alpn((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host,
                sizeof(host)-1, bio, bio, v->group, 0, (uintptr_t)protocols, sizeof(protocols)-1)
                : v->create((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host, sizeof(host)-1, bio, bio);
        } else if (early_client) {
            tls = bhash_tls13_resume_early(ticket, (uintptr_t)entropy, bio, bio);
            assert(tls && !bhash_tls13_resume(ticket, (uintptr_t)entropy, bio, bio));
            bhash_tls13_session_free(ticket);
        } else {
            assert(!bhash_tls13_session_max_early_data(ticket));
            assert(!bhash_tls13_resume_early(ticket, (uintptr_t)entropy, bio, bio));
            tls = bhash_tls13_resume_ex(ticket, (uintptr_t)entropy, bio, bio,
                round == 2 ? BHASH_TLS13_CLIENT_DEFER_KEY_SHARE : 0);
            assert(tls && !bhash_tls13_resume(ticket, (uintptr_t)entropy, bio, bio));
            bhash_tls13_session_free(ticket);
        }
        assert(tls);
        if (early_client) ticket = early_client_exchange(tls, round != 0);
        else session_exchange(tls, !port, round);
        assert(bhash_tls13_get_group(tls) == (round == 3 ? BHASH_TLS13_X25519 : v->group));
        unsigned char selected[255];
        int64_t size = bhash_tls13_get_alpn(tls, (uintptr_t)selected, sizeof(selected));
        assert(alpn ? size == 8 && !memcmp(selected, "http/1.1", 8) : size == 0);
        if (port && !early_client) {
            ticket = bhash_tls13_take_session(tls);
            assert(ticket);
        }
        bhash_tls13_free(tls);
        bhash_bio_free(bio);
    }
    if (port) bhash_tls13_session_free(ticket);
    else {
        close_loopback(listener);
        bhash_tls13_server_sessions_free(cache);
        bhash_tls13_server_replay_cache_free(replay);
        bhash_pem_free(pem);
        bhash_bio_free(view);
    }
    printf("TLS 1.3 %s %s %s %s %s with OpenSSL passed\n", suite, group, alpn ? "ALPN" : "default", port ? "client" : "server",
           early_client || !port ? "0-RTT" : "session resumption");
}

void kem_native_test(void) {
    uint16_t groups[] = {BHASH_TLS13_X25519, BHASH_TLS13_MLKEM512, BHASH_TLS13_MLKEM768,
                         BHASH_TLS13_MLKEM1024, BHASH_TLS13_X25519MLKEM768};
    bhash_bio input = bhash_bio_new(), output = bhash_bio_new();
    const char host[] = "server.example.test";
    const int invalid[] = {-1, 0, 32, 31};
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++) {
        assert(!bhash_tls13_new_x509_shares((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host,
            sizeof(host)-1, input, output, groups, 5, invalid[i]));
        assert(!bhash_bio_pending(output));
    }
    bhash_bio_free(input);
    bhash_bio_free(output);
    for (size_t i = 0; i < sizeof(profiles)/sizeof(profiles[0]); i++) check_kem(&profiles[i]);
}

void tls12_native_test(void) {
    unsigned char leaf[8192], issuer[8192], key[8192];
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, fixture("compat-leaf.der", leaf, sizeof(leaf))},
        {(uintptr_t)issuer, fixture("compat-issuer.der", issuer, sizeof(issuer))}
    };
    bhash_bio view = bhash_bio_new_view((uintptr_t)key, fixture("compat-key.pem", key, sizeof(key)));
    bhash_pem pem = bhash_pem_read(view);
    assert(pem);
    for (int corrupt_finished = 0; corrupt_finished <= 1; ++corrupt_finished) {
        bhash_bio ci = bhash_bio_new(), co = bhash_bio_new();
        bhash_bio si = bhash_bio_new(), so = bhash_bio_new();
        const char name[] = "server.example.test";
        bhash_tls12 client = bhash_tls12_client_new((uintptr_t)"compat-ca.pem", 0,
            (uintptr_t)name, sizeof(name)-1, ci, co);
        bhash_tls12 server = bhash_tls12_server_new((uintptr_t)chain, 2,
            bhash_pem_data(pem), bhash_pem_length(pem), si, so);
        assert(client && server && !bhash_tls12_get_cipher(client));
        assert(!bhash_tls12_step(server));
        // Split ClientHello across two TLS records, inside its handshake header.
        unsigned char hello[512];
        int64_t size = bhash_bio_read(co, (uintptr_t)hello, sizeof(hello));
        assert(size > 7 && size < 260 && hello[0] == 22 && hello[4] == size - 5);
        hello[4] = 2;
        assert(bhash_bio_write(si, (uintptr_t)hello, 7) == 7 && !bhash_tls12_step(server));
        hello[4] = (unsigned char)(size - 7);
        assert(bhash_bio_write(si, (uintptr_t)hello, 5) == 5);
        assert(bhash_bio_write(si, (uintptr_t)(hello + 7), size - 7) == size - 7);
        assert(!bhash_tls12_step(server));
        transfer(so, ci, 0);
        assert(!bhash_tls12_step(client));
        transfer(co, si, corrupt_finished);
        if (corrupt_finished) {
            assert(bhash_tls12_step(server) == -1 && !bhash_tls12_get_cipher(server));
            assert(!bhash_bio_pending(so));
        } else {
            assert(bhash_tls12_step(server) == 1);
            transfer(so, ci, 0);
            assert(bhash_tls12_step(client) == 1 && bhash_tls12_get_cipher(client) == 49195);
            assert(bhash_tls12_write(client, (uintptr_t)"secret", 6) == 6);
            transfer(co, si, 1);
            unsigned char data[6] = {0};
            assert(bhash_tls12_read(server, (uintptr_t)data, sizeof(data)) == -1 && !data[0]);
            assert(bhash_tls12_step(server) == -1);
        }
        bhash_tls12_free(client);
        bhash_tls12_free(server);
        bhash_bio_free(ci);
        bhash_bio_free(co);
        bhash_bio_free(si);
        bhash_bio_free(so);
    }
    bhash_pem_free(pem);
    bhash_bio_free(view);
    puts("TLS 1.2 native fragmentation and authentication failure tests passed");
}
