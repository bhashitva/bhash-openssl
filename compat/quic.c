#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#endif
#include "internal.h"

void quic_free(struct quic_transport *q) {
    if (!q) return;
    if (q->conn) bhash_quic_free(q->conn);
    BIO_ADDR_free(q->source);
    BIO_ADDR_free(q->peer);
    free(q);
}

int quic_start(struct quic_transport *q, BIO *input, BIO *output, X509_STORE *trust,
               const char *host, const unsigned char *alpn, uint16_t group) {
    if (!datagram_prepare(input) || (output != input && !datagram_prepare(output))) return 0;
    q->source = BIO_ADDR_new();
    if (!q->source) return 0;
    if (!q->peer && output->kind == DGRAM_BIO) {
        q->peer = BIO_ADDR_new();
        if (!q->peer || !BIO_dgram_detect_peer_addr(output, q->peer) || !datagram_ip(q->peer)) return 0;
    }
    q->conn = bhash_quic_client_new_ex((uintptr_t)trust->file, (uintptr_t)trust->directory,
        (uintptr_t)host, strlen(host), (uintptr_t)(alpn + 1), alpn[0], group);
    return q->conn && bhash_compat_quic_timer(q->conn, (uintptr_t)&q->last) >= 0;
}

int quic_deadline(struct quic_transport *q, struct timeval *tv, int *infinite) {
    if (!tv || !infinite) return 0;
    *infinite = 1;
    tv->tv_sec = tv->tv_usec = 0;
    if (!q || !q->conn) return 1;
    int64_t now;
    int64_t delay = bhash_compat_quic_timer(q->conn, (uintptr_t)&now);
    if (delay < 0) return 0;
    if (q->pending) {
        *infinite = 0;
    } else if (delay) {
        *infinite = 0;
        int64_t elapsed = now - q->last;
        if (elapsed < delay) {
            delay -= elapsed;
            tv->tv_sec = (long)(delay / 1000);
            tv->tv_usec = (long)(delay % 1000) * 1000;
        }
    }
    return 1;
}

/* Retrieving a packet advances the native flight cursor. A blocked write
 * must retry those exact bytes, even if the clock advances meanwhile. */
static int flush_packets(struct quic_transport *q, BIO *output) {
    for (;;) {
        if (!q->pending) {
            int64_t n = bhash_quic_next(q->conn, (uintptr_t)q->packet, sizeof(q->packet));
            if (n <= 0) return n == 0;
            q->pending = (size_t)n;
        }
        BIO_MSG msg = {.data = q->packet, .data_len = q->pending, .peer = q->peer};
        size_t sent;
        if (!BIO_sendmmsg(output, &msg, sizeof(msg), 1, 0, &sent)) return 0;
        if (!sent) return 1;
        if (msg.data_len != q->pending) return 0;
        q->pending = 0;
    }
}

int quic_events(struct quic_transport *q, BIO *input, BIO *output) {
    if (!q->conn) return 1;
    int64_t now;
    if (bhash_compat_quic_timer(q->conn, (uintptr_t)&now) < 0) return 0;
    if (!q->pending && bhash_quic_timeout(q->conn, now - q->last) < 0) return 0;
    q->last = now;
    if (!flush_packets(q, output)) return 0;
    if (q->pending) return 1;
    /* A busy socket must leave time for the caller's other connections. */
    for (int i = 0; i < 32 && bhash_quic_status(q->conn) < 2; i++) {
        unsigned char packet[2049];
        BIO_MSG msg = {.data = packet, .data_len = sizeof(packet), .peer = q->source};
        size_t received;
        if (!BIO_recvmmsg(input, &msg, sizeof(msg), 1, 0, &received)) return 0;
        if (!received) break;
        if (input->kind == DGRAM_BIO && !datagram_address_equal(q->peer, q->source)) continue;
        if (bhash_quic_receive(q->conn, (uintptr_t)packet, msg.data_len) < 0) return 0;
        if (!flush_packets(q, output)) return 0;
        if (q->pending) break;
    }
    return 1;
}
