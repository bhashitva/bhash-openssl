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

static bhash_dtls12 server_new(int rsa) {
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
    bhash_dtls12 peer = bhash_dtls12_server_new((uintptr_t)chain, count,
        bhash_pem_data(pem), bhash_pem_length(pem));
    bhash_pem_free(pem);
    bhash_bio_free(view);
    assert(peer);
    return peer;
}

static bhash_dtls12 client_new(const char *host) {
    bhash_dtls12 peer = bhash_dtls12_client_new((uintptr_t)"compat-ca.pem", 0,
        (uintptr_t)host, strlen(host));
    assert(peer);
    return peer;
}

struct packet {
    unsigned char bytes[1200];
    int64_t size;
};

static int next(bhash_dtls12 peer, struct packet *packet) {
    packet->size = bhash_dtls12_next(peer, (uintptr_t)packet->bytes, sizeof(packet->bytes));
    assert(packet->size >= 0 && packet->size <= 1200);
    return packet->size != 0;
}

static int64_t feed(bhash_dtls12 peer, const struct packet *packet) {
    return bhash_dtls12_receive(peer, (uintptr_t)packet->bytes, packet->size);
}

static int flight(bhash_dtls12 peer, struct packet *packets, int capacity) {
    int count = 0;
    while (count < capacity && next(peer, &packets[count])) ++count;
    assert(count && count < capacity);
    return count;
}

static void memory_test(void) {
    bhash_dtls12 client = client_new("server.example.test"), server = server_new(0);
    struct packet packets[12], first;
    assert(bhash_dtls12_next(client, (uintptr_t)first.bytes, 1) == -2);
    assert(next(client, &first) && first.bytes[13] == 1);
    assert(!bhash_dtls12_receive(server, (uintptr_t)first.bytes, first.size - 1));
    assert(!bhash_dtls12_timeout(client, 999) && bhash_dtls12_timeout(client, 1) == 1);
    assert(next(client, &packets[0]) && packets[0].size == first.size);
    assert(memcmp(first.bytes + 5, packets[0].bytes + 5, 6));
    assert(!memcmp(first.bytes + 13, packets[0].bytes + 13, first.size - 13));
    assert(feed(server, &packets[0]) == 1);
    assert(next(server, &packets[0]) && packets[0].bytes[13] == 3);
    assert(feed(client, &packets[0]) == 1);
    assert(next(client, &packets[0]) && feed(server, &packets[0]) == 1);
    int count = flight(server, packets, 12);
    assert(count >= 5);
    // Deliver the certificate fragments and the rest of the flight backwards.
    for (int i = count - 1; i >= 0; --i) {
        assert(feed(client, &packets[i]) == 1);
        if (i == count - 1) assert(feed(client, &packets[i]) == 1);
    }
    assert(flight(client, packets, 12) == 3);
    assert(feed(server, &packets[0]) == 1);
    assert(feed(server, &packets[2]) == 1 && !bhash_dtls12_status(server));
    assert(feed(server, &packets[1]) == 1 && bhash_dtls12_status(server) == 49195);
    // Lose the server's final flight. Retransmit with a fresh record number.
    assert(flight(server, packets, 12) == 2);
    assert(bhash_dtls12_timeout(client, 1000) == 1);
    assert(flight(client, packets, 12) == 3);
    assert(feed(server, &packets[2]) == 1);
    assert(flight(server, packets, 12) == 2);
    assert(feed(client, &packets[0]) == 1 && feed(client, &packets[1]) == 1);
    assert(bhash_dtls12_status(client) == 49195);
    unsigned char data[1163] = {0};
    assert(bhash_dtls12_write(client, (uintptr_t)data, sizeof(data)+1) == -1);
    assert(bhash_dtls12_write(client, (uintptr_t)data, sizeof(data)) == sizeof(data));
    assert(next(client, &first) && first.size == 1200);
    assert(bhash_dtls12_write(client, (uintptr_t)"later", 5) == 5);
    assert(next(client, &packets[0]));
    packets[0].bytes[packets[0].size-1] ^= 1;
    assert(!feed(server, &packets[0]));
    packets[0].bytes[packets[0].size-1] ^= 1;
    assert(feed(server, &packets[0]) == 1);
    assert(bhash_dtls12_read(server, (uintptr_t)data, 4) == -2);
    assert(bhash_dtls12_read(server, (uintptr_t)data, 5) == 5 && !memcmp(data, "later", 5));
    assert(!feed(server, &packets[0]) && feed(server, &first) == 1 && !feed(server, &first));
    assert(bhash_dtls12_read(server, (uintptr_t)data, sizeof(data)) == sizeof(data));
    // A valid but previously unseen packet outside the window is stale.
    assert(bhash_dtls12_write(client, (uintptr_t)"old", 3) == 3 && next(client, &first));
    for (int i = 0; i < 64; i++) {
        assert(bhash_dtls12_write(client, (uintptr_t)"a", 1) == 1);
        assert(next(client, &packets[0]));
    }
    assert(feed(server, &packets[0]) == 1);
    assert(bhash_dtls12_read(server, (uintptr_t)data, sizeof(data)) == 1);
    assert(!feed(server, &first) && !bhash_dtls12_read(server, (uintptr_t)data, sizeof(data)));
    assert(bhash_dtls12_shutdown(client) == 1 && next(client, &first) && feed(server, &first) == 1);
    assert(bhash_dtls12_read(server, (uintptr_t)data, sizeof(data)) == -3);
    bhash_dtls12_free(client);
    bhash_dtls12_free(server);
    client = client_new("server.example.test");
    for (int i = 0; i < 6; ++i) {
        assert(next(client, &first) && !next(client, &packets[0]));
        assert(bhash_dtls12_timeout(client, 60000) == 1);
    }
    assert(next(client, &first) && bhash_dtls12_timeout(client, 60000) == -1);
    assert(bhash_dtls12_status(client) == -1);
    bhash_dtls12_free(client);
    puts("DTLS 1.2 cookie, fragmentation, reordering, retransmission, replay and close tests passed");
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
    bhash_dtls12 peer = port ? client_new(rsa ? "other.example.test" : "server.example.test") : server_new(rsa);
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
    while (now_ms() - start < 15000) {
        int64_t now = now_ms();
        assert(bhash_dtls12_timeout(peer, now - last) >= 0);
        last = now;
        int64_t status = bhash_dtls12_status(peer);
        assert(status >= 0);
        if (status && !sent) {
            assert(status == (rsa ? 49199 : 49195));
            assert(bhash_dtls12_write(peer, (uintptr_t)"bhash-dtls\n", 11) == 11);
            sent = 1;
        }
        struct packet packet;
        while (next(peer, &packet)) {
            assert(connected && send(fd, (const char *)packet.bytes, (int)packet.size, 0) == packet.size);
        }
        if (received) break;
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(fd, &readers);
        struct timeval interval = {0, 100000};
        int ready = select((int)fd + 1, &readers, NULL, NULL, &interval);
        assert(ready >= 0);
        if (!ready) continue;
        unsigned char wire[16384];
        socklen_t length = sizeof(addr);
        int n = (int)recvfrom(fd, (char *)wire, sizeof(wire), 0, (struct sockaddr *)&addr, &length);
        if (n <= 0) {
            fprintf(stderr, "DTLS 1.2 UDP receive failed, suite %lld, sent %d, received %d\n",
                    (long long)bhash_dtls12_status(peer), sent, received);
            perror("recvfrom");
            exit(1);
        }
        if (!connected) {
            assert(!connect(fd, (struct sockaddr *)&addr, length));
            connected = 1;
        }
        if (bhash_dtls12_receive(peer, (uintptr_t)wire, n) < 0) {
            fprintf(stderr, "DTLS 1.2 %s rejected record type %u, epoch %u, length %d\n",
                    port ? "client" : "server", wire[0], wire[4], n);
            exit(1);
        }
        if (bhash_dtls12_status(peer) > 0) {
            int64_t size = bhash_dtls12_read(peer, (uintptr_t)wire, sizeof(wire));
            if (size > 0) {
                assert(size >= 12 && !memcmp(wire, "openssl-dtls", 12));
                received = 1;
                assert(bhash_dtls12_shutdown(peer) == 1);
            }
        }
    }
    assert(sent && received);
    printf("DTLS 1.2 %s with OpenSSL %s passed\n", port ? "client" : "server", rsa ? "RSA" : "P-256");
    bhash_dtls12_free(peer);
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
