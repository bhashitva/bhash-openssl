#include <bhashopenssl.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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

void kem_native_test(void) {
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
