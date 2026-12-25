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
#include <bhashopenssl.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static bhash_quic server_new(int rsa) {
    unsigned char leaf[8192], issuer[8192], key[8192];
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, fixture(rsa ? "compat-site.der" : "compat-leaf.der", leaf, sizeof(leaf))},
        {(uintptr_t)issuer, fixture("compat-issuer.der", issuer, sizeof(issuer))}
    };
    bhash_bio view = bhash_bio_new_view((uintptr_t)key,
        fixture(rsa ? "compat-site.key" : "compat-key.pem", key, sizeof(key)));
    bhash_pem pem = bhash_pem_read(view);
    assert(pem);
    int count = 2;
#ifndef _WIN32
    if (rsa) count = 1;
#endif
    bhash_quic peer = bhash_quic_server_new((uintptr_t)chain, count,
        bhash_pem_data(pem), bhash_pem_length(pem), (uintptr_t)"bhash-test", 10);
    bhash_pem_free(pem);
    bhash_bio_free(view);
    assert(peer);
    return peer;
}

static bhash_quic client_new(const char *host) {
    bhash_quic peer = bhash_quic_client_new((uintptr_t)"compat-ca.pem", 0,
        (uintptr_t)host, strlen(host), (uintptr_t)"bhash-test", 10);
    assert(peer);
    return peer;
}

struct packet {
    unsigned char bytes[1200];
    int64_t size;
};

static int next(bhash_quic peer, struct packet *packet) {
    packet->size = bhash_quic_next(peer, (uintptr_t)packet->bytes, sizeof(packet->bytes));
    assert(packet->size >= 0 && packet->size <= 1200);
    return packet->size != 0;
}

static int64_t feed(bhash_quic peer, const struct packet *packet) {
    int64_t result = bhash_quic_receive(peer, (uintptr_t)packet->bytes, packet->size);
    if (result != 1) fprintf(stderr, "QUIC packet 0x%02x length %lld result %lld\n",
                             packet->bytes[0], (long long)packet->size, (long long)result);
    return result;
}

static void transfer(bhash_quic from, bhash_quic to) {
    struct packet packet;
    while (next(from, &packet)) assert(feed(to, &packet) == 1);
}

static void memory_test(void) {
    bhash_quic client = client_new("server.example.test"), server = server_new(0);
    struct packet packet, first, second;
    assert(bhash_quic_next(client, (uintptr_t)packet.bytes, 1199) == -2);
    assert(next(client, &packet) && packet.size == 1200);
    assert(!bhash_quic_receive(server, (uintptr_t)packet.bytes, 1199));
    packet.bytes[1199] ^= 1;
    assert(!bhash_quic_receive(server, (uintptr_t)packet.bytes, packet.size));
    assert(bhash_quic_timeout(client, 1000) == 1);
    assert(next(client, &packet));
    assert(feed(server, &packet) == 1);
    assert(next(server, &packet) && feed(client, &packet) == 1);
    assert(next(server, &first) && next(server, &second));
    assert(feed(client, &second) == 1 && !bhash_quic_status(client));
    assert(feed(client, &first) == 1 && bhash_quic_status(client) == 1);
    transfer(client, server);
    assert(bhash_quic_status(server) == 1);
    transfer(server, client);
    transfer(client, server);
    unsigned char data[2200], reply[2200];
    for (size_t i = 0; i < sizeof(data); i++) data[i] = (unsigned char)i;
    assert(bhash_quic_write(client, (uintptr_t)data, sizeof(data)) == sizeof(data));
    assert(bhash_quic_finish(client) && next(client, &first) && next(client, &second));
    assert(!next(client, &packet));
    assert(feed(server, &second) == 1 && !bhash_quic_read(server, (uintptr_t)reply, sizeof(reply)));
    assert(!feed(server, &second));
    first.bytes[first.size-1] ^= 1;
    assert(!feed(server, &first));
    first.bytes[first.size-1] ^= 1;
    assert(feed(server, &first) == 1);
    assert(bhash_quic_read(server, (uintptr_t)reply, sizeof(reply)) == sizeof(reply));
    assert(!memcmp(reply, data, sizeof(data)) && bhash_quic_read(server, (uintptr_t)reply, 1) == -2);
    assert(bhash_quic_write(server, (uintptr_t)"reply", 5) == 5);
    assert(bhash_quic_finish(server) == 1);
    transfer(server, client);
    assert(bhash_quic_read(client, (uintptr_t)reply, 5) == 5 && !memcmp(reply, "reply", 5));
    assert(bhash_quic_read(client, (uintptr_t)reply, 5) == -2);
    assert(bhash_quic_close(client) == 1);
    transfer(client, server);
    assert(bhash_quic_status(server) == 2);
    bhash_quic_free(client);
    bhash_quic_free(server);
    puts("QUIC v1 Initial padding, recovery, reordered CRYPTO and STREAM, replay, FIN and close passed");
}

static int64_t now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

static void network_test(int port, int rsa) {
#ifdef _WIN32
    WSADATA ws;
    assert(!WSAStartup(MAKEWORD(2,2), &ws));
#endif
    udp_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd != INVALID_SOCKET);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    bhash_quic peer = port ? client_new(rsa ? "other.example.test" : "server.example.test") : server_new(rsa);
    int connected = port != 0;
    if (connected) {
        assert(!connect(fd, (struct sockaddr *)&addr, sizeof(addr)));
    } else {
        assert(!bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
        socklen_t length = sizeof(addr);
        assert(!getsockname(fd, (struct sockaddr *)&addr, &length));
        printf("%d\n", (int)ntohs(addr.sin_port));
        fflush(stdout);
    }
    int64_t start = now_ms(), last = start;
    int sent = 0, received = 0;
    int64_t response_time = 0;
    unsigned int tx = 0, rx = 0;
    while (now_ms() - start < 15000) {
        int64_t now = now_ms();
        assert(bhash_quic_timeout(peer, now - last) >= 0);
        last = now;
        int64_t status = bhash_quic_status(peer);
        assert(status >= 0);
        if (status == 1 && !sent && (port || received)) {
            assert(bhash_quic_write(peer, (uintptr_t)"bhash-quic\n", 11) == 11);
            assert(bhash_quic_finish(peer) == 1);
            sent = 1;
            response_time = now;
        }
        // Give the peer time to consume the response and send its ACK.
        // The CLI keeps stdin open with -ign_eof until the server closes.
        if (!port && sent && status == 1 && now - response_time >= 250) {
            assert(bhash_quic_close(peer) == 1);
            status = 2;
        }
        struct packet packet;
        while (next(peer, &packet)) {
            ++tx;
            if (tx < 8) fprintf(stderr, "QUIC tx %u type %02x size %lld\n", tx, packet.bytes[0],
                                (long long)packet.size);
            assert(connected && send(fd, (const char *)packet.bytes, (int)packet.size, 0) == packet.size);
        }
        if (sent && received && (port || status == 2)) break;
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(fd, &readers);
        struct timeval interval = {0, 100000};
        int ready = select((int)fd + 1, &readers, NULL, NULL, &interval);
        assert(ready >= 0);
        if (!ready) continue;
        unsigned char wire[2048];
        socklen_t length = sizeof(addr);
        int n = (int)recvfrom(fd, (char *)wire, sizeof(wire), 0, (struct sockaddr *)&addr, &length);
        assert(n > 0);
        if (!connected) {
            assert(!connect(fd, (struct sockaddr *)&addr, length));
            connected = 1;
        }
        int64_t result = bhash_quic_receive(peer, (uintptr_t)wire, n);
        ++rx;
        if (rx < 8) fprintf(stderr, "QUIC rx %u type %02x size %d result %lld\n",
                            rx, wire[0], n, (long long)result);
        if (result < 0) {
            // The native test driver can report the last parsed frame type
            // from the internal alert slot without dumping packet contents.
            int64_t frame;
            memcpy(&frame, (const void *)(peer + 84856), sizeof(frame));
            fprintf(stderr, "QUIC %s rejected packet 0x%02x length %d, status %lld, last frame %lld\n",
                    port ? "client" : "server", wire[0], n, (long long)status, (long long)frame);
            exit(1);
        }
        if (bhash_quic_status(peer) == 1) {
            int64_t size = bhash_quic_read(peer, (uintptr_t)wire, sizeof(wire));
            if (size > 0) {
                assert(size >= 12 && !memcmp(wire, "openssl-quic", 12));
                received = 1;
                if (port) assert(bhash_quic_close(peer) == 1);
            }
        }
    }
    if (!sent || !received) {
        fprintf(stderr, "QUIC %s timed out, status %lld, sent %d, received %d\n",
                port ? "client" : "server", (long long)bhash_quic_status(peer), sent, received);
        exit(1);
    }
    printf("QUIC v1 %s with OpenSSL %s passed\n", port ? "client" : "server", rsa ? "RSA" : "P-256");
    bhash_quic_free(peer);
    closesocket(fd);
#ifdef _WIN32
    WSACleanup();
#endif
}

int main(int argc, char **argv) {
    if (argc == 1) memory_test();
    else {
        assert(argc == 3 && (!strcmp(argv[2], "rsa") || !strcmp(argv[2], "ec")));
        network_test(atoi(argv[1]), !strcmp(argv[2], "rsa"));
    }
    return 0;
}
