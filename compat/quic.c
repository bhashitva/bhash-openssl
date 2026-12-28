#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#endif
#include "internal.h"
#ifndef _WIN32
#include <stdio.h>
#endif

void quic_free(struct quic_transport *q) {
    if (!q) return;
    if (q->conn) bhash_quic_free(q->conn);
    BIO_ADDR_free(q->source);
    BIO_ADDR_free(q->peer);
    free(q);
}

int quic_start(struct quic_transport *q, BIO *input, BIO *output, X509_STORE *trust,
               const char *host, const unsigned char *alpn, const struct quic_options *options) {
    if (!datagram_prepare(input) || (output != input && !datagram_prepare(output))) return 0;
    q->source = BIO_ADDR_new();
    if (!q->source) return 0;
    if (!q->peer && output->kind == DGRAM_BIO) {
        q->peer = BIO_ADDR_new();
        if (!q->peer || !BIO_dgram_detect_peer_addr(output, q->peer) || !datagram_ip(q->peer)) return 0;
    }
    q->conn = bhash_compat_quic_client((uintptr_t)trust->file, (uintptr_t)trust->directory,
        (uintptr_t)host, strlen(host), (uintptr_t)alpn, alpn[0] + 1, (uintptr_t)options);
    return q->conn && bhash_compat_quic_timer(q->conn, (uintptr_t)&q->last) >= 0;
}

int64_t quic_delay(struct quic_transport *q) {
    if (!q || !q->conn) return INT64_MAX;
    if (q->pending) return 0;
    int64_t now;
    int64_t delay = bhash_compat_quic_timer(q->conn, (uintptr_t)&now);
    if (delay < 0) return -1;
    if (!delay) return INT64_MAX;
    int64_t elapsed = now - q->last;
    return elapsed < delay ? delay - elapsed : 0;
}

int quic_timeout(int64_t delay, struct timeval *tv, int *infinite) {
    if (!tv || !infinite || delay < 0) return 0;
    *infinite = delay == INT64_MAX;
    if (*infinite) delay = 0;
    tv->tv_sec = (long)(delay / 1000);
    tv->tv_usec = (long)(delay % 1000) * 1000;
    return 1;
}

int quic_wait(SSL *ssl) {
    int fd = SSL_get_fd(ssl);
    struct timeval tv;
    int infinite;
    if (fd < 0 || !SSL_get_event_timeout(ssl, &tv, &infinite)) return 0;
#ifdef _WIN32
    SOCKET socket_fd = (SOCKET)fd;
#else
    if (fd >= FD_SETSIZE) return 0;
    int socket_fd = fd;
#endif
    fd_set read_set, write_set;
    FD_ZERO(&read_set);
    FD_ZERO(&write_set);
    FD_SET(socket_fd, &read_set);
    if (SSL_net_write_desired(ssl)) FD_SET(socket_fd, &write_set);
    return select(fd + 1, &read_set, &write_set, NULL, infinite ? NULL : &tv) >= 0;
}

/* Retrieving a packet advances the native flight cursor. A blocked write
 * must retry those exact bytes, even if the clock advances meanwhile. */
static int flush_packets(struct quic_transport *q, BIO *output) {
    for (;;) {
        if (!q->pending) {
            int64_t n = bhash_quic_next(q->conn, (uintptr_t)q->packet, sizeof(q->packet));
            if (n <= 0) return n == 0;
            q->pending = (size_t)n;
#ifndef _WIN32
            if (getenv("BHASH_QUIC_TRACE"))
                fprintf(stderr, "QUIC tx %02x %d\n", q->packet[0], (int)n);
#endif
        }
        BIO_MSG msg = {.data = q->packet, .data_len = q->pending, .peer = q->peer};
        size_t sent;
        if (!BIO_sendmmsg(output, &msg, sizeof(msg), 1, 0, &sent)) return 0;
        if (!sent) return 1;
        if (msg.data_len != q->pending) return 0;
        q->pending = 0;
    }
}

int quic_route_id(struct quic_transport *q) {
    uint64_t info[2];
    if (!bhash_compat_quic_stream(q->conn, -1, (uintptr_t)info)) return 0;
    memcpy(q->local_id, info, sizeof(q->local_id));
    return 1;
}

int quic_tick(struct quic_transport *q, BIO *output) {
    int64_t now;
    if (bhash_compat_quic_timer(q->conn, (uintptr_t)&now) < 0) return 0;
    if (!q->pending && bhash_quic_timeout(q->conn, now - q->last) < 0) return 0;
    q->last = now;
    return flush_packets(q, output);
}

int quic_receive(struct quic_transport *q, BIO *output, const void *packet, size_t size) {
    int64_t result = bhash_quic_receive(q->conn, (uintptr_t)packet, size);
#ifndef _WIN32
    if (getenv("BHASH_QUIC_TRACE"))
        fprintf(stderr, "QUIC rx %02x %d result %d state %d\n", ((const unsigned char *)packet)[0],
                (int)size, (int)result, (int)bhash_quic_status(q->conn));
#endif
    if (result <= 0) return (int)result;
    return flush_packets(q, output) ? 1 : -1;
}

int quic_events(struct quic_transport *q, BIO *input, BIO *output) {
    if (!q->conn) return 1;
    if (!quic_tick(q, output)) return 0;
    /* A busy socket must leave time for the caller's other connections. */
    for (int i = 0; i < 32 && !q->pending && bhash_quic_status(q->conn) < 2; i++) {
        unsigned char packet[2049];
        BIO_MSG msg = {.data = packet, .data_len = sizeof(packet), .peer = q->source};
        size_t received;
        if (!BIO_recvmmsg(input, &msg, sizeof(msg), 1, 0, &received)) return 0;
        if (!received) break;
        if (input->kind == DGRAM_BIO && !datagram_address_equal(q->peer, q->source)) continue;
        if (quic_receive(q, output, packet, msg.data_len) < 0) return 0;
    }
    return 1;
}
