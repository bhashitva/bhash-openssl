#include <bhashopenssl.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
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

static void transfer(bhash_bio source, bhash_bio dest, int corrupt) {
    unsigned char wire[8192];
    int64_t size = bhash_bio_read(source, (uintptr_t)wire, sizeof(wire));
    assert(size > 0 && !bhash_bio_pending(source));
    if (corrupt) wire[size - 1] ^= 1;
    assert(bhash_bio_write(dest, (uintptr_t)wire, size) == size);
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
