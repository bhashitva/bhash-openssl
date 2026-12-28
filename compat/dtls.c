#include "internal.h"

// A DTLS SSL owns one association. The datagram BIO owns the transport.
void dtls_free(struct dtls_transport *d) {
    if (!d) return;
    if (d->conn) bhash_dtls12_free(d->conn);
    BIO_ADDR_free(d->peer);
    BIO_ADDR_free(d->source);
    compat_clear(d->data, sizeof(d->data));
    free(d);
}

int dtls_bind(struct dtls_transport *d, BIO *input, BIO *output, int server) {
    if (!datagram_prepare(input) || (input != output && !datagram_prepare(output)) ||
        input->kind != output->kind) return 0;
    unsigned int mtu = BIO_dgram_get_mtu(output);
    if (!d->mtu) d->mtu = mtu && mtu < 1200 ? mtu : 1200;
    if (d->mtu < 256 || d->mtu > 1200) return 0;
    if (input->kind == DGRAM_PAIR_BIO) return 1;
    d->source = BIO_ADDR_new();
    d->peer = BIO_ADDR_new();
    if (!d->source || !d->peer) return 0;
    if (BIO_dgram_detect_peer_addr(output, d->peer)) {
        if (!datagram_ip(d->peer) || !BIO_ADDR_rawport(d->peer)) return 0;
        // An address learned from getpeername belongs to a connected socket.
        return output->remote || BIO_ctrl_set_connected(output, d->peer);
    }
    return server;
}

int64_t dtls_delay(struct dtls_transport *d) {
    if (!d->conn || d->pending) return INT64_MAX;
    int64_t now;
    int64_t delay = bhash_compat_dtls_timer(d->conn, (uintptr_t)&now);
    if (delay < 0) return -1;
    if (!delay) return INT64_MAX;
    int64_t elapsed = now - d->last;
    return elapsed < delay ? delay - elapsed : 0;
}

// The native cursor advances on extraction. Keep the exact wire bytes until
// the BIO accepts the entire datagram, including across timer callbacks.
static int flush_flight(struct dtls_transport *d, BIO *output) {
    for (;;) {
        if (!d->pending) {
            int64_t n = bhash_dtls12_next(d->conn, (uintptr_t)d->wire, d->mtu);
            if (n <= 0) return n == 0;
            d->pending = (size_t)n;
        }
        int n = datagram_io(output, d->wire, d->pending, 0, d->peer, 1);
        if (n == BHASH_BIO_WANT_WRITE) return 1;
        if (n != (int)d->pending) return 0;
        d->pending = 0;
    }
}

int dtls_tick(struct dtls_transport *d, BIO *output) {
    int64_t now;
    if (bhash_compat_dtls_timer(d->conn, (uintptr_t)&now) < 0) return -1;
    int64_t elapsed = d->last && now >= d->last ? now - d->last : 0;
    d->last = now;
    int64_t result = d->pending ? 0 : bhash_dtls12_timeout(d->conn, elapsed);
    if (result < 0 || !flush_flight(d, output)) return -1;
    return (int)result;
}

int dtls_events(struct dtls_transport *d, BIO *input, BIO *output) {
    if (dtls_tick(d, output) < 0) return 0;
    // Bound the work per event and leave the next application datagram on
    // the BIO until the caller consumes the buffered one.
    for (int i = 0; i < 32 && !d->pending && !d->available && !d->received; ++i) {
        int n = datagram_io(input, d->wire, sizeof(d->wire), 1, d->source, 1);
        if (n == BHASH_BIO_WANT_READ) break;
        if (n < 0) return 0;
        if (!n || (d->peer && datagram_ip(d->peer) && !datagram_address_equal(d->peer, d->source))) continue;
        int64_t progress = bhash_dtls12_receive(d->conn, (uintptr_t)d->wire, n);
        if (progress < 0) return 0;
        if (!progress) continue;
        // A listening UDP socket is pinned to the first accepted peer.
        if (d->peer && !datagram_ip(d->peer)) {
            if (!datagram_ip(d->source) || !BIO_ADDR_copy(d->peer, d->source) ||
                !BIO_dgram_set_peer(output, d->peer) ||
                (input != output && !BIO_dgram_set_peer(input, d->peer))) return 0;
        }
        if (!flush_flight(d, output)) return 0;
        if (bhash_dtls12_status(d->conn) > 0) {
            int64_t size = bhash_dtls12_read(d->conn, (uintptr_t)d->data, sizeof(d->data));
            if (size == -3) d->received = 1;
            else if (size < 0) return 0;
            else d->available = (int)size;
        }
    }
    return 1;
}
