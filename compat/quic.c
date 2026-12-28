#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#endif
#include "internal.h"

void quic_free(struct quic_transport *q) {
    if (!q) return;
    if (q->conn) bhash_quic_free(q->conn);
    BIO_ADDR_free(q->source);
    BIO_ADDR_free(q->candidate);
    BIO_free(q->candidate_bio);
    BIO_ADDR_free(q->peer);
    free(q);
}

int quic_start(struct quic_transport *q, BIO *input, BIO *output, X509_STORE *trust,
               const char *host, const unsigned char *alpn, const struct quic_options *options,
               bhash_tls13_session ticket, const uint64_t *limits) {
    if (!datagram_prepare(input) || (output != input && !datagram_prepare(output))) return 0;
    q->source = BIO_ADDR_new();
    if (!q->source) return 0;
    if (!q->peer && output->kind == DGRAM_BIO) {
        q->peer = BIO_ADDR_new();
        if (!q->peer || !BIO_dgram_detect_peer_addr(output, q->peer) || !datagram_ip(q->peer)) return 0;
    }
    q->conn = ticket ? bhash_compat_quic_resume(ticket, (uintptr_t)limits, (uintptr_t)trust->file,
                                               (uintptr_t)trust->directory)
                     : bhash_compat_quic_client((uintptr_t)trust->file, (uintptr_t)trust->directory,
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

int quic_wait(SSL *ssl, struct quic_transport *q) {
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
    if (q && q->candidate_bio) {
        int other = q->candidate_bio->fd;
#ifndef _WIN32
        if (other >= FD_SETSIZE) return 0;
        FD_SET(other, &read_set);
        if (SSL_net_write_desired(ssl)) FD_SET(other, &write_set);
#else
        FD_SET((SOCKET)other, &read_set);
        if (SSL_net_write_desired(ssl)) FD_SET((SOCKET)other, &write_set);
#endif
        if (other > fd) fd = other;
    }
    return select(fd + 1, &read_set, &write_set, NULL, infinite ? NULL : &tv) >= 0;
}

/* Retrieving a packet advances the native flight cursor. A blocked write
 * must retry those exact bytes, even if the clock advances meanwhile. */
static int flush_packets(struct quic_transport *q, BIO *output) {
    for (;;) {
        if (!q->pending) {
            int64_t n = bhash_quic_next_on(q->conn, (uintptr_t)q->packet, sizeof(q->packet),
                                           (uintptr_t)&q->pending_path);
            if (n <= 0) return n == 0;
            q->pending = (size_t)n;
        }
        int alternate = q->pending_path != q->active_path;
        if (alternate && (!q->candidate || q->pending_path != q->candidate_path)) return 0;
        BIO *socket = alternate && q->candidate_bio ? q->candidate_bio : output;
        BIO_MSG msg = {.data = q->packet, .data_len = q->pending, .peer = alternate ? q->candidate : q->peer};
        size_t sent;
        if (!BIO_sendmmsg(socket, &msg, sizeof(msg), 1, 0, &sent)) return 0;
        if (!sent) return 1;
        if (msg.data_len != q->pending) return 0;
        q->pending = 0;
    }
}

static void drop_candidate(struct quic_transport *q) {
    BIO_ADDR_free(q->candidate);
    BIO_free(q->candidate_bio);
    q->candidate = NULL;
    q->candidate_bio = NULL;
    q->candidate_path = 0;
}

void quic_promote_candidate(struct quic_transport *q) {
    BIO_ADDR_free(q->peer);
    q->peer = q->candidate;
    q->candidate = NULL;
    q->active_path = q->candidate_path;
    q->candidate_path = 0;
}

int quic_tick(struct quic_transport *q, BIO *output) {
    int64_t now;
    if (bhash_compat_quic_timer(q->conn, (uintptr_t)&now) < 0) return 0;
    if (!q->pending && bhash_quic_timeout(q->conn, now - q->last) < 0) return 0;
    q->last = now;
    if (q->candidate && !q->pending && !bhash_quic_path_status(q->conn, q->candidate_path))
        drop_candidate(q);
    return flush_packets(q, output);
}

int quic_receive(struct quic_transport *q, BIO *output, const void *packet, size_t size, const BIO_ADDR *source) {
    int64_t path = q->active_path;
    if (source && !datagram_address_equal(source, q->peer)) {
        if (q->candidate && !datagram_address_equal(source, q->candidate)) return 0;
        if (!q->candidate) {
            q->candidate = BIO_ADDR_dup(source);
            if (!q->candidate) return -1;
            q->candidate_path = ++q->next_path;
        }
        path = q->candidate_path;
    }
    int64_t result = bhash_quic_receive_on(q->conn, path, (uintptr_t)packet, size);
    if (result <= 0) {
        if (q->candidate && !q->pending && !bhash_quic_path_status(q->conn, q->candidate_path))
            drop_candidate(q);
        return (int)result;
    }
    if (q->candidate && bhash_quic_path_status(q->conn, q->candidate_path) == BHASH_QUIC_PATH_ACTIVE)
        quic_promote_candidate(q);
    return flush_packets(q, output) ? 1 : -1;
}

static int receive_socket(struct quic_transport *q, BIO *input, BIO *output, int alternate) {
    const BIO_ADDR *peer = alternate ? q->candidate : q->peer;
    int64_t path = alternate ? q->candidate_path : q->active_path;
    for (int i = 0; i < 32 && !q->pending && bhash_quic_status(q->conn) < 2; i++) {
        unsigned char packet[2049];
        BIO_MSG msg = {.data = packet, .data_len = sizeof(packet), .peer = q->source};
        size_t received;
        if (!BIO_recvmmsg(input, &msg, sizeof(msg), 1, 0, &received)) return 0;
        if (!received) break;
        if (input->kind == DGRAM_BIO && !datagram_address_equal(peer, q->source)) continue;
        if (bhash_quic_receive_on(q->conn, path, (uintptr_t)packet, msg.data_len) < 0 ||
            !flush_packets(q, output)) return 0;
    }
    return 1;
}

int quic_events(struct quic_transport *q, BIO *input, BIO *output) {
    if (!q->conn) return 1;
    if (!quic_tick(q, output) || !receive_socket(q, input, output, 0)) return 0;
    return !q->candidate_bio || receive_socket(q, q->candidate_bio, output, 1);
}
