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

#include "quic_fixture.h"

static const struct quic_group {
    int id;
    const char *name;
} groups[] = {
    {BHASH_TLS13_X25519, "X25519"},
    {BHASH_TLS13_MLKEM512, "MLKEM512"},
    {BHASH_TLS13_MLKEM768, "MLKEM768"},
    {BHASH_TLS13_MLKEM1024, "MLKEM1024"},
    {BHASH_TLS13_X25519MLKEM768, "X25519MLKEM768"},
    {BHASH_TLS13_SECP256R1MLKEM768, "SecP256r1MLKEM768"},
    {BHASH_TLS13_SECP384R1MLKEM1024, "SecP384r1MLKEM1024"}
};

static const size_t group_count = sizeof(groups) / sizeof(groups[0]);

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
    return bhash_quic_receive(peer, (uintptr_t)packet->bytes, packet->size);
}

static void transfer(bhash_quic from, bhash_quic to) {
    struct packet packet;
    while (next(from, &packet)) assert(feed(to, &packet) == 1);
}

_Static_assert(sizeof(bhash_quic_recovery_stats) == 160, "QUIC recovery snapshot ABI");

static bhash_quic_recovery_stats recovery(bhash_quic peer) {
    bhash_quic_recovery_stats stats;
    assert(bhash_quic_recovery_info(peer, (uintptr_t)&stats) == 1);
    assert(stats.bytes_in_flight == stats.flight_bytes[0] + stats.flight_bytes[1] + stats.flight_bytes[2]);
    return stats;
}

// Exercise the same stream operations used by the English API with a
// deterministic clock and explicit datagram delivery.
extern int64_t bhash_compat_quic_open(bhash_quic conn, int64_t mode);
extern int64_t bhash_compat_quic_read(bhash_quic conn, int64_t id, uintptr_t dest, int64_t length, int64_t early);
extern int64_t bhash_compat_quic_write(bhash_quic conn, int64_t id, uintptr_t data, int64_t length);

static int path_packet(bhash_quic peer, struct packet *packet, int64_t *path) {
    packet->size = bhash_quic_next_on(peer, (uintptr_t)packet->bytes, sizeof(packet->bytes), (uintptr_t)path);
    assert(packet->size >= 0);
    return packet->size != 0;
}

static int64_t path_feed(bhash_quic peer, int64_t path, const struct packet *packet) {
    return bhash_quic_receive_on(peer, path, (uintptr_t)packet->bytes, packet->size);
}

static void path_test(void) {
    bhash_quic client = client_new("server.example.test", BHASH_TLS13_X25519);
    bhash_quic server = server_new(0, BHASH_TLS13_X25519);
    assert(!bhash_quic_probe(client, 1));
    for (int turn = 0; turn < 4; ++turn) {
        transfer(client, server);
        transfer(server, client);
    }
    assert(!bhash_quic_probe(server, 1) && !bhash_quic_migrate(client, 1));
    assert(bhash_quic_path_status(client, 0) == BHASH_QUIC_PATH_ACTIVE);
    assert(bhash_quic_write(client, (uintptr_t)"a", 1) == 1);
    struct packet original, probe, response, packet;
    int64_t path;
    assert(path_packet(client, &original, &path) && path == 0);
    assert(path_feed(server, 0, &original) == 1);
    assert(bhash_quic_probe(client, 1));
    assert(path_packet(client, &probe, &path) && path == 1 && probe.size == 1200);
    assert(memcmp(original.bytes + 1, probe.bytes + 1, 8));
    assert(!bhash_quic_migrate(client, 1));
    probe.bytes[1199] ^= 1;
    assert(!path_feed(server, 1, &probe) && !bhash_quic_path_status(server, 1));
    probe.bytes[1199] ^= 1;
    assert(path_feed(server, 1, &probe) == 1 && !path_feed(server, 1, &probe));
    assert(path_packet(server, &response, &path) && path == 1 && response.size == 1200);
    assert(path_feed(client, 0, &response) == 1);
    assert(!bhash_quic_migrate(client, 1));
    // A response on the old route cannot validate the candidate. A new
    // challenge must use a fresh packet number and an unpredictable token.
    assert(bhash_quic_timeout(client, 1000) >= 0);
    assert(path_packet(client, &packet, &path) && path == 1 && packet.size == 1200);
    assert(memcmp(packet.bytes, probe.bytes, 1200));
    assert(path_feed(server, 1, &packet) == 1);
    assert(path_packet(server, &response, &path) && path == 1);
    assert(path_feed(client, 1, &response) == 1);
    for (int turn = 0; turn < 6; ++turn) {
        while (path_packet(server, &packet, &path)) assert(path_feed(client, path, &packet) == 1);
        while (path_packet(client, &packet, &path)) assert(path_feed(server, path, &packet) == 1);
    }
    assert(bhash_quic_path_status(client, 1) == BHASH_QUIC_PATH_VALIDATED);
    assert(bhash_quic_path_status(server, 0) == BHASH_QUIC_PATH_ACTIVE);
    assert(bhash_quic_migrate(client, 1));
    assert(bhash_quic_write(client, (uintptr_t)"b", 1) == 1);
    for (int turn = 0; turn < 6; ++turn) {
        while (path_packet(client, &packet, &path)) {
            assert(path == 1 && path_feed(server, path, &packet) == 1);
        }
        while (path_packet(server, &packet, &path)) assert(path_feed(client, path, &packet) == 1);
    }
    assert(bhash_quic_path_status(server, 1) == BHASH_QUIC_PATH_ACTIVE);
    char data[2];
    assert(bhash_quic_read(server, (uintptr_t)data, sizeof(data)) == 2 && !memcmp(data, "ab", 2));
    assert(bhash_quic_write(server, (uintptr_t)"ok", 2) == 2);
    assert(path_packet(server, &packet, &path) && path == 1 && path_feed(client, 1, &packet) == 1);
    assert(bhash_quic_read(client, (uintptr_t)data, sizeof(data)) == 2 && !memcmp(data, "ok", 2));
    assert(bhash_quic_probe(client, 2));
    for (int i = 0; i < 3; ++i) {
        assert(path_packet(client, &packet, &path) && path == 2 && packet.size == 1200);
        assert(bhash_quic_timeout(client, 1000) >= 0);
    }
    assert(!bhash_quic_path_status(client, 2) && bhash_quic_path_status(client, 1) == BHASH_QUIC_PATH_ACTIVE);
    bhash_quic_free(client);
    bhash_quic_free(server);
    puts("QUIC path validation, CID rotation, migration and timeout passed");
}

static void phase_test(int server_sender) {
    bhash_quic client = client_new("server.example.test", BHASH_TLS13_X25519);
    bhash_quic server = server_new(0, BHASH_TLS13_X25519);
    assert(!bhash_quic_key_update(client) && !bhash_quic_key_update(server));
    for (int i = 0; i < 3; i++) {
        transfer(client, server);
        transfer(server, client);
    }
    assert(bhash_quic_write(client, (uintptr_t)"x", 1) == 1);
    transfer(client, server);
    char data[4];
    assert(bhash_quic_read(server, (uintptr_t)data, 1) == 1);
    transfer(server, client);
    transfer(client, server);
    bhash_quic sender = server_sender ? server : client;
    bhash_quic receiver = server_sender ? client : server;
    struct packet previous, current;
    assert(bhash_quic_write(sender, (uintptr_t)"a", 1) == 1 && next(sender, &previous));
    assert(bhash_quic_key_update(sender) && !bhash_quic_key_update(sender));
    assert(bhash_quic_write(sender, (uintptr_t)"b", 1) == 1 && next(sender, &current));
    // A forged packet cannot commit the new phase or consume its number.
    current.bytes[current.size - 1] ^= 1;
    assert(!feed(receiver, &current));
    current.bytes[current.size - 1] ^= 1;
    assert(feed(receiver, &current) == 1 && !feed(receiver, &current));
    assert(!bhash_quic_read(receiver, (uintptr_t)data, sizeof(data)));
    assert(feed(receiver, &previous) == 1 && !feed(receiver, &previous));
    assert(bhash_quic_read(receiver, (uintptr_t)data, sizeof(data)) == 2 && !memcmp(data, "ab", 2));
    transfer(receiver, sender);
    transfer(sender, receiver);
    assert(bhash_quic_timeout(sender, 10) >= 0 && bhash_quic_timeout(receiver, 10) >= 0);
    // A second update returns to the original phase bit with fresh keys.
    assert(bhash_quic_write(sender, (uintptr_t)"c", 1) == 1 && next(sender, &previous));
    assert(bhash_quic_key_update(sender) && next(sender, &current));
    assert(feed(receiver, &current) == 1);
    assert(bhash_quic_timeout(receiver, 10000) >= 0 && !feed(receiver, &previous));
    assert(!bhash_quic_read(receiver, (uintptr_t)data, sizeof(data)));
    bhash_quic_free(client);
    bhash_quic_free(server);
    printf("QUIC %s key updates, delayed packets and key retirement passed\n", server_sender ? "server" : "client");
}

static void fair_recovery(void) {
    bhash_quic client = client_new("server.example.test", BHASH_TLS13_X25519);
    bhash_quic server = server_new(0, BHASH_TLS13_X25519);
    for (int i = 0; i < 3; i++) {
        transfer(client, server);
        transfer(server, client);
    }
    assert(bhash_quic_status(client) == 1 && bhash_quic_status(server) == 1);
    assert(bhash_compat_quic_open(client, 0) == 0 && bhash_compat_quic_open(client, 0) == 4);
    unsigned char input[32768], output[32768];
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (unsigned char)(i ^ (i >> 8));
    assert(bhash_quic_write(client, (uintptr_t)input, sizeof(input)) == sizeof(input));
    assert(bhash_compat_quic_write(client, 4, (uintptr_t)"x", 1) == 1);
    assert(bhash_quic_write(client, (uintptr_t)"y", 1) == 0);
    struct packet packets[4];
    for (int i = 0; i < 4; i++) assert(next(client, &packets[i]));
    // Lose the first fragment on stream 0. Stream 4 must make progress
    // even though its first packet arrives after a later fragment on 0.
    assert(feed(server, &packets[2]) == 1 && feed(server, &packets[1]) == 1);
    assert(!feed(server, &packets[1]) && feed(server, &packets[3]) == 1);
    assert(bhash_compat_quic_open(server, 1) == 0 && bhash_compat_quic_open(server, 1) == 4);
    assert(bhash_compat_quic_read(server, 4, (uintptr_t)output, 1, 0) == 1 && output[0] == 'x');
    assert(!bhash_quic_read(server, (uintptr_t)output, sizeof(output)));
    transfer(server, client);
    assert(recovery(client).packets_lost[2] == 1);
    assert(!bhash_quic_write(client, (uintptr_t)"y", 1));
    for (int i = 0; i < 32; i++) {
        assert(bhash_quic_timeout(client, 10) >= 0);
        transfer(client, server);
        transfer(server, client);
    }
    assert(!recovery(client).bytes_in_flight);
    assert(bhash_quic_read(server, (uintptr_t)output, sizeof(output)) == sizeof(output));
    assert(!memcmp(input, output, sizeof(input)));
    transfer(server, client);
    assert(bhash_quic_write(client, (uintptr_t)"y", 1) == 1);
    bhash_quic_free(client);
    bhash_quic_free(server);
    puts("QUIC stream fairness and bounded flow control during recovery passed");
}

static void recovery_test(int server_sender) {
    int group = BHASH_TLS13_X25519;
    bhash_quic client = client_new("server.example.test", group), server = server_new(0, group);
    struct packet packet, packets[32];
    assert(recovery(client).congestion_window == 12000);
    assert(next(client, &packet));
    bhash_quic_recovery_stats initial = recovery(client);
    assert(initial.flight_bytes[0] == 1200 && initial.next_timeout_ms == 997);
    assert(bhash_quic_timeout(client, 12) == 0 && feed(server, &packet) == 1);
    transfer(server, client);
    assert(recovery(client).latest_rtt_ms == 12 && recovery(client).packets_acked[0] == 1);
    transfer(client, server);
    transfer(server, client);
    transfer(client, server);
    assert(bhash_quic_status(client) == 1 && bhash_quic_status(server) == 1);
    assert(!recovery(client).flight_bytes[0] && !recovery(server).flight_bytes[1]);
    // The server can reply only after the client has opened stream 0.
    if (server_sender) {
        assert(bhash_quic_write(client, (uintptr_t)"x", 1) == 1);
        transfer(client, server);
        char request;
        assert(bhash_quic_read(server, (uintptr_t)&request, 1) == 1 && request == 'x');
        transfer(server, client);
        transfer(client, server);
    }
    bhash_quic sender = server_sender ? server : client;
    bhash_quic receiver = server_sender ? client : server;
    unsigned char input[32768], output[32768];
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (unsigned char)(i ^ (i >> 8));
    assert(bhash_quic_timeout(sender, 100) == 0);
    assert(bhash_quic_write(sender, (uintptr_t)input, sizeof(input)) == sizeof(input));
    size_t count = 0;
    for (;;) {
        assert(count < 32);
        if (!next(sender, &packets[count])) {
            bhash_quic_recovery_stats blocked = recovery(sender);
            if (blocked.bytes_in_flight + 1200 > blocked.congestion_window) break;
            assert(blocked.pacing_blocks && blocked.next_timeout_ms > 0);
            assert(bhash_quic_timeout(sender, blocked.next_timeout_ms) == 0);
            continue;
        }
        count++;
    }
    bhash_quic_recovery_stats before = recovery(sender);
    assert(count >= 4 && before.pacing_blocks && before.bytes_in_flight <= before.congestion_window);
    assert(before.bytes_in_flight + 1200 > before.congestion_window);
    // Drop the first datagram. Deliver the third before the second and
    // duplicate it. The ACK for the rest now crosses the packet threshold.
    assert(feed(receiver, &packets[2]) == 1 && !feed(receiver, &packets[2]));
    assert(feed(receiver, &packets[1]) == 1);
    for (size_t i = 3; i < count; i++) assert(feed(receiver, &packets[i]) == 1);
    assert(bhash_quic_read(receiver, (uintptr_t)output, sizeof(output)) == 0);
    transfer(receiver, sender);
    bhash_quic_recovery_stats lost = recovery(sender);
    assert(lost.packets_lost[2] == 1 && lost.bytes_in_flight == 0);
    assert(lost.congestion_window < before.congestion_window && lost.congestion_window >= 2400);
    assert(lost.slow_start_threshold == lost.congestion_window);
    assert(lost.probes_sent == 0);
    size_t used = 0;
    for (int turn = 0; turn < 128 && used < sizeof(output); turn++) {
        assert(bhash_quic_timeout(sender, 20) >= 0);
        transfer(sender, receiver);
        int64_t n = bhash_quic_read(receiver, (uintptr_t)(output + used), sizeof(output) - used);
        assert(n >= 0);
        used += (size_t)n;
        transfer(receiver, sender);
    }
    assert(used == sizeof(output) && !memcmp(output, input, used));
    assert(!recovery(sender).bytes_in_flight);
    // A single missing packet below the packet threshold is only lost
    // after the time threshold. Keep the two send timestamps identical.
    assert(bhash_quic_timeout(sender, 100) == 0);
    assert(bhash_quic_write(sender, (uintptr_t)input, 2200) == 2200);
    assert(next(sender, &packets[0]) && next(sender, &packets[1]));
    assert(feed(receiver, &packets[1]) == 1);
    transfer(receiver, sender);
    bhash_quic_recovery_stats gap = recovery(sender);
    assert(gap.packets_lost[2] == 1 && gap.bytes_in_flight > 0 && gap.next_timeout_ms > 0);
    assert(bhash_quic_timeout(sender, gap.next_timeout_ms) == 1);
    assert(recovery(sender).packets_lost[2] == 2 && !recovery(sender).probes_sent);
    transfer(sender, receiver);
    assert(bhash_quic_read(receiver, (uintptr_t)output, 2200) == 2200 && !memcmp(output, input, 2200));
    transfer(receiver, sender);
    // A lone lost FIN needs a PTO, not a packet-threshold loss declaration.
    assert(bhash_quic_timeout(sender, 100) >= 0 && bhash_quic_finish(sender) == 1);
    assert(next(sender, &packet));
    bhash_quic_recovery_stats fin = recovery(sender);
    assert(fin.next_timeout_ms > 0 && bhash_quic_timeout(sender, fin.next_timeout_ms - 1) == 0);
    assert(bhash_quic_timeout(sender, 1) == 1 && next(sender, &packet));
    assert(recovery(sender).probes_sent == 1 && recovery(sender).pto_count == 1);
    assert(feed(receiver, &packet) == 1 && bhash_quic_read(receiver, (uintptr_t)output, 1) == -2);
    transfer(receiver, sender);
    assert(!recovery(sender).pto_count);
    bhash_quic_free(client);
    bhash_quic_free(server);
    printf("QUIC %s recovery passed ACK gaps, duplicate packets, pacing, congestion and FIN probes\n",
           server_sender ? "server" : "client");
}

static void memory_test(const struct quic_group *selected) {
    int group = selected->id;
    bhash_quic client = client_new("server.example.test", group), server = server_new(0, group);
    assert(server);
    assert(!bhash_quic_get_group(client) && !bhash_quic_get_group(server));
    struct packet packet, first, second;
    assert(bhash_quic_next(client, (uintptr_t)packet.bytes, 1199) == -2);
    assert(next(client, &packet) && packet.size == 1200);
    assert(!bhash_quic_receive(server, (uintptr_t)packet.bytes, 1199));
    packet.bytes[1199] ^= 1;
    assert(!bhash_quic_receive(server, (uintptr_t)packet.bytes, packet.size));
    assert(bhash_quic_timeout(client, 1000) == 1);
    assert(next(client, &packet));
    int fragmented = group != BHASH_TLS13_X25519 && group != BHASH_TLS13_MLKEM512;
    if (fragmented) {
        // The client and server key shares each span two padded Initials.
        assert(next(client, &second) && second.size == 1200);
        assert(feed(server, &second) == 1 && !bhash_quic_status(server));
        assert(!feed(server, &second));
    }
    assert(feed(server, &packet) == 1);
    assert(next(server, &packet) && packet.size == 1200);
    if (fragmented) {
        assert(next(server, &second) && second.size == 1200);
        assert(feed(client, &second) == 1 && !bhash_quic_status(client));
    }
    assert(feed(client, &packet) == 1);
    assert(next(server, &first) && next(server, &second));
    assert(feed(client, &second) == 1 && !bhash_quic_status(client));
    assert(feed(client, &first) == 1 && bhash_quic_status(client) == 1);
    transfer(client, server);
    assert(bhash_quic_status(server) == 1);
    assert(bhash_quic_get_group(client) == group && bhash_quic_get_group(server) == group);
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
    printf("QUIC v1 %s Initial padding, recovery, reordered CRYPTO and STREAM, replay, FIN and close passed\n",
           selected->name);
}

static void reject_wrong_host(int group) {
    bhash_quic client = client_new("wrong.example.test", group), server = server_new(0, group);
    assert(server);
    struct packet packet;
    transfer(client, server);
    int64_t result = 0;
    while (next(server, &packet) && result >= 0) result = feed(client, &packet);
    assert(result == -1 && bhash_quic_status(client) == -1);
    assert(bhash_quic_write(client, (uintptr_t)"data", 4) == -1);
    bhash_quic_free(client);
    bhash_quic_free(server);
    puts("QUIC v1 rejected a mismatched server hostname before stream access");
}

static void reject_wrong_group(void) {
    const char *host = "server.example.test";
    assert(!bhash_quic_client_new_ex((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host, strlen(host),
                                    (uintptr_t)"bhash-test", 10, 0xFFFF));
    assert(!server_new(0, 0xFFFF));
    for (size_t i = 0; i < group_count; ++i) {
        for (size_t j = 0; j < group_count; ++j) {
            if (i == j) continue;
            bhash_quic client = client_new(host, groups[i].id), server = server_new(0, groups[j].id);
            assert(server);
            struct packet packet;
            int64_t result = 0;
            while (next(client, &packet) && result >= 0) result = feed(server, &packet);
            assert(result == -1 && bhash_quic_status(server) == -1 && !bhash_quic_get_group(server));
            assert(bhash_quic_write(server, (uintptr_t)"data", 4) == -1);
            bhash_quic_free(client);
            bhash_quic_free(server);
        }
    }
    puts("QUIC v1 rejected mismatched key exchange groups in both directions");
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

static void network_test(int port, int rsa, const struct quic_group *selected) {
    int group = selected->id;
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
    bhash_quic peer = port ? client_new(rsa ? "other.example.test" : "server.example.test", group)
                           : server_new(rsa, group);
    assert(peer);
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
    int sent = 0, received = 0, dropped = 0;
    uint64_t before_probes = 0;
    int64_t response_time = 0;
    while (now_ms() - start < 15000) {
        int64_t now = now_ms();
        assert(bhash_quic_timeout(peer, now - last) >= 0);
        last = now;
        int64_t status = bhash_quic_status(peer);
        assert(status >= 0);
        if (status == 1) {
            assert(bhash_quic_get_group(peer) == group);
        }
        struct packet packet;
        if (status == 1 && !sent && (port || received)) {
            // Drain the remaining handshake and connection-ID frames before
            // deliberately dropping the first packet with stream data.
            while (next(peer, &packet))
                assert(send(fd, (const char *)packet.bytes, (int)packet.size, 0) == packet.size);
            before_probes = recovery(peer).probes_sent;
            assert(bhash_quic_write(peer, (uintptr_t)"bhash-quic\n", 11) == 11);
            assert(bhash_quic_finish(peer) == 1);
            sent = 1;
            response_time = now;
        }
        // Give the peer time to consume the response and send its ACK.
        // The CLI keeps stdin open with -ign_eof until the server closes.
        if (!port && sent && status == 1 && now - response_time >= 250 &&
            recovery(peer).probes_sent > before_probes) {
            assert(bhash_quic_close(peer) == 1);
            status = 2;
        }
        while (next(peer, &packet)) {
            // Drop the first application datagram after queuing the message.
            // The reference peer must receive the bytes on a fresh packet number.
            if (sent && !dropped && !(packet.bytes[0] & 0x80) && recovery(peer).flight_bytes[2]) {
                dropped = 1;
                continue;
            }
            assert(connected && send(fd, (const char *)packet.bytes, (int)packet.size, 0) == packet.size);
        }
        if (sent && received && (port || status == 2)) break;
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(fd, &readers);
        int64_t wait = recovery(peer).next_timeout_ms;
        if (wait < 0 || wait > 100) wait = 100;
        struct timeval interval = {0, (long)wait * 1000};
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
        if (result < 0) {
            fprintf(stderr, "QUIC %s rejected packet 0x%02x length %d, status %lld\n",
                    port ? "client" : "server", wire[0], n, (long long)status);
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
    assert(dropped && recovery(peer).probes_sent > before_probes);
    printf("QUIC v1 %s %s with OpenSSL %s passed after application packet loss\n", selected->name,
           port ? "client" : "server", rsa ? "RSA" : "P-256");
    bhash_quic_free(peer);
    closesocket(fd);
#ifdef _WIN32
    WSACleanup();
#endif
}

int main(int argc, char **argv) {
    if (argc == 1) {
        for (size_t i = 0; i < group_count; ++i) {
            memory_test(&groups[i]);
            reject_wrong_host(groups[i].id);
        }
        reject_wrong_group();
        recovery_test(0);
        recovery_test(1);
        fair_recovery();
        path_test();
        phase_test(0);
        phase_test(1);
    } else {
        assert((argc == 3 || argc == 4) && (!strcmp(argv[2], "rsa") || !strcmp(argv[2], "ec")));
        const char *name = argc == 4 ? argv[3] : "X25519";
        size_t i = 0;
        while (i < group_count && strcmp(name, groups[i].name)) ++i;
        assert(i < group_count);
        network_test(atoi(argv[1]), !strcmp(argv[2], "rsa"), &groups[i]);
    }
    return 0;
}
