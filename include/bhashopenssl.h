#ifndef BHASHOPENSSL_H
#define BHASHOPENSSL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linux x86-64 and ARM64, Windows x86-64. Addresses are exact uintptr_t casts of C pointers. */
typedef uintptr_t bhash_bio;
typedef uintptr_t bhash_pem;
typedef uintptr_t bhash_tls13;
#define BHASH_TLS13_X25519 29
#define BHASH_TLS13_MLKEM512 512
#define BHASH_TLS13_MLKEM768 513
#define BHASH_TLS13_MLKEM1024 514
#define BHASH_TLS13_X25519MLKEM768 4588
#define BHASH_TLS13_SECP256R1MLKEM768 4587
#define BHASH_TLS13_SECP384R1MLKEM1024 4589
typedef uintptr_t bhash_tls12;
typedef uintptr_t bhash_dtls12;
typedef uintptr_t bhash_quic;
typedef uintptr_t bhash_tls13_session;
typedef uintptr_t bhash_tls13_server_sessions;
typedef uintptr_t bhash_tls13_sni_config;
typedef uintptr_t bhash_tls13_server_replay_cache;
typedef uintptr_t bhash_tls13_server_ticket_keyring;
typedef uintptr_t bhash_epoll;

bhash_bio bhash_bio_new(void);
/* The caller keeps length bytes live until the view is freed. */
bhash_bio bhash_bio_new_view(uintptr_t bytes, int64_t length);
/*
 * Wraps an already connected TCP socket. On Linux, set the desired blocking
 * mode before creating the BIO. On Windows, pass the native Winsock SOCKET
 * as fd. A successful wrap sets it to nonblocking. Keep the mode while the
 * BIO is live. close_on_free is 0 to
 * borrow or 1 to take ownership on success. On failure the caller retains
 * the fd.
 * read can return a short count, 0 on peer EOF, or -1 on error. write
 * sends the full count unless an error occurs, then returns the partial
 * count or -1 if no bytes were sent. On a nonblocking socket, no progress
 * returns WANT_READ or WANT_WRITE as appropriate. pending reports bytes
 * queued by TCP for receive or -1 on error. set_eof and reset return 0
 * for TCP BIOs.
 */
bhash_bio bhash_bio_new_tcp(int64_t fd, int64_t close_on_free);
void bhash_bio_free(bhash_bio bio);
int64_t bhash_bio_pending(bhash_bio bio);
int64_t bhash_bio_set_eof(bhash_bio bio, int64_t code);
int64_t bhash_bio_reset(bhash_bio bio);
int64_t bhash_bio_read(bhash_bio bio, uintptr_t dest, int64_t count);
int64_t bhash_bio_write(bhash_bio bio, uintptr_t source, int64_t count);
enum {
    BHASH_BIO_WANT_READ = -7,
    BHASH_BIO_WANT_WRITE = -8
};
/*
 * Flush queued TLS output on a nonblocking TCP BIO. Returns 1 when
 * drained, WANT_WRITE while blocked, or -1 on error. Memory BIOs and
 * blocking TCP BIOs return 1.
 */
int64_t bhash_bio_flush(bhash_bio bio);

enum {
    BHASH_TCP_IPV4 = 4,
    BHASH_TCP_IPV6 = 6,
    BHASH_TCP_WANT_READ = BHASH_BIO_WANT_READ,
    BHASH_TCP_WANT_WRITE = BHASH_BIO_WANT_WRITE
};
typedef struct {
    uint8_t address[16]; /* Network-order bytes. IPv4 uses the first four. */
    uint16_t port;       /* Host order. Zero requests an ephemeral listen port. */
    uint16_t family;     /* BHASH_TCP_IPV4 or BHASH_TCP_IPV6. */
    uint32_t scope_id;   /* Host order, for scoped IPv6 addresses. */
} bhash_tcp_endpoint;

/*
 * Starts a nonblocking TCP connection. Returns 1 if connected, WANT_WRITE
 * if pending, or -1 on error. The caller owns the fd written to fd_out on
 * 1 or WANT_WRITE. On error fd_out receives -1. After writable readiness,
 * call connect_finish until 1 or -1. The caller also closes the descriptor
 * when connect_finish fails. A pending descriptor cannot be wrapped in a BIO.
 */
int64_t bhash_tcp_connect(const bhash_tcp_endpoint *peer, int64_t *fd_out);
int64_t bhash_tcp_connect_finish(int64_t fd);
/*
 * Returns a nonblocking, non-inheritable listener fd or -1 on error.
 * backlog must be positive. An all-zero address binds all interfaces in
 * the selected family. Discover a kernel-assigned port with local_port.
 */
int64_t bhash_tcp_listen(const bhash_tcp_endpoint *local, int64_t backlog);
/* Returns an owning, nonblocking, non-inheritable fd, WANT_READ, or -1. */
int64_t bhash_tcp_accept(int64_t listener);
int64_t bhash_tcp_local_port(int64_t fd); /* Host-order port or -1. */
/* Closes a raw fd. Returns 1 on success or -1 on error. */
int64_t bhash_tcp_close(int64_t fd);

enum {
    BHASH_EPOLL_ADD = 1,
    BHASH_EPOLL_DELETE = 2,
    BHASH_EPOLL_MODIFY = 3,
    BHASH_EPOLL_READ = 1,
    BHASH_EPOLL_WRITE = 4,
    BHASH_EPOLL_ERROR = 8,
    BHASH_EPOLL_HANGUP = 16,
    BHASH_EPOLL_PEER_CLOSED = 8192,
    BHASH_EPOLL_HANDSHAKE_TIMEOUT = 65536,
    BHASH_EPOLL_IDLE_TIMEOUT = 131072,
    BHASH_EPOLL_SHUTDOWN_TIMEOUT = 262144,
    BHASH_EPOLL_INTERRUPTED = -9
};
typedef struct {
    uint64_t token;
    uint64_t events;
} bhash_epoll_event;
/*
 * Level-triggered readiness loop using epoll on Linux and WSAPoll on Windows.
 * batch_capacity is 1 to 4096 and caps one wait's event batch.
 * Windows supports up to 4096 registrations per loop.
 * Serialize loop operations. Freeing the loop leaves watched fds open.
 */
bhash_epoll bhash_epoll_new(int64_t batch_capacity);
void bhash_epoll_free(bhash_epoll loop);
/*
 * Add, modify, or delete a watch. Accepted interest bits are READ, WRITE,
 * and PEER_CLOSED. ERROR and HANGUP may arrive independently of interests.
 * The kernel returns the supplied token with each event. Returns 1 or -1.
 */
int64_t bhash_epoll_ctl(bhash_epoll loop, int64_t operation, int64_t fd,
                        uint64_t interests, uint64_t token);
/*
 * Wait for up to capacity events. timeout_ms is -1 for indefinite wait or
 * a nonnegative millisecond timeout. Returns an event count, 0 on timeout,
 * INTERRUPTED on EINTR, or -1 on error.
 */
int64_t bhash_epoll_wait(bhash_epoll loop, bhash_epoll_event *events, int64_t capacity,
                         int64_t timeout_ms);
/*
 * Watch a TLS connection's nonblocking TCP BIO. Pass result = 0 for initial
 * registration or the last TLS operation result to select a WANT direction.
 * Queued ciphertext enables WRITE, and PEER_CLOSED is always monitored.
 * Delete the watch before freeing the connection or its BIO. Returns 1 or -1.
 */
int64_t bhash_tls13_epoll_ctl(bhash_epoll loop, int64_t operation, bhash_tls13 connection,
                              int64_t result, uint64_t interests, uint64_t token);
/*
 * Add a TLS watch with per-connection monotonic deadlines in milliseconds.
 * Each timeout is 0 (disabled) or 1 to 2147483647. The handshake budget
 * runs from registration to a successful step. Thereafter successful
 * application reads and writes refresh the idle deadline. Readiness,
 * retries, and handshake progress do not extend a deadline.
 * Modify or delete using bhash_tls13_epoll_ctl. On expiration wait emits
 * the watch token and one timeout event bit, invalidates TLS, and removes
 * the watch. Free the TLS handle and BIO to release the socket.
 * Returns 1 on registration or -1 on failure.
 */
int64_t bhash_tls13_epoll_add_timed(bhash_epoll loop, bhash_tls13 connection,
                                    uint64_t interests, uint64_t token,
                                    int64_t handshake_timeout_ms, int64_t idle_timeout_ms);
/*
 * Advance an already registered handshake or drain and update its interest mask.
 * Returns the same results as bhash_tls13_step or -1 on an epoll error.
 * During drain, CLOSED means both close_notify messages were exchanged
 * and the watch was removed. An I/O or TLS error also removes the watch.
 * On deadline expiration wait reports SHUTDOWN_TIMEOUT and removes the watch.
 */
int64_t bhash_tls13_epoll_step(bhash_epoll loop, bhash_tls13 connection, uint64_t token);
/*
 * Start draining one registered TLS connection after finishing application
 * work. The loop drives any pending handshake, flushes queued ciphertext,
 * sends close_notify and waits for the peer's authenticated close_notify.
 * Late inbound application data is consumed by the drain. Retrying the
 * request can only shorten its deadline. Returns 1 or -1. timeout_ms must
 * be 1 to 2147483647. Use epoll_step on readiness until a terminal result.
 */
int64_t bhash_tls13_epoll_drain(bhash_epoll loop, bhash_tls13 connection, int64_t timeout_ms);
/*
 * Stop new registrations and start draining all registered TLS connections.
 * Optionally remove one registered raw listener by fd, or pass -1. The
 * caller owns and closes listeners and connection BIOs. Remove any other
 * listeners before entering drain. Returns 1 or -1.
 */
int64_t bhash_epoll_drain(bhash_epoll loop, int64_t listener, int64_t timeout_ms);
/* Number of TLS watches still registered or -1 for an invalid loop. */
int64_t bhash_epoll_tls_pending(bhash_epoll loop);

/* Accepts memory BIOs. Returns an owning handle or zero on failure or EOF. */
bhash_pem bhash_pem_read(bhash_bio bio);
void bhash_pem_free(bhash_pem pem);
/* Accessors require a live handle. Result addresses remain valid until free. */
uintptr_t bhash_pem_name(bhash_pem pem);
uintptr_t bhash_pem_header(bhash_pem pem);
uintptr_t bhash_pem_data(bhash_pem pem);
int64_t bhash_pem_length(bhash_pem pem);

/*
 * Starts an external-PSK TLS 1.3 client and queues its ClientHello.
 * psk addresses a 32-byte high-entropy PSK. entropy addresses 64 fresh bytes
 * from a trusted random source. The identity must contain 1 to 128 bytes.
 * The caller owns the buffers and BIOs. Pass the same connected TCP BIO
 * as input and output. For memory BIOs, use distinct handles, with empty writable
 * output and writable input for incremental feeds. Nonblocking TCP
 * constructors queue output for step or bio_flush.
 * Returns zero on failure.
 */
bhash_tls13 bhash_tls13_new(uintptr_t psk, uintptr_t identity, int64_t identity_length,
                           uintptr_t entropy, bhash_bio input, bhash_bio output);
enum {
    BHASH_TLS13_CLIENT_DEFER_KEY_SHARE = 1,
    BHASH_TLS13_CLIENT_EARLY_DATA = 2, /* bhash_tls13_resume_ex only */
    BHASH_TLS13_CLIENT_REQUIRE_OCSP_STAPLE = 4, /* X.509 constructors only */
    BHASH_TLS13_CLIENT_BINARY_IP = 8 /* X.509 constructors with options only */
};
/* With DEFER_KEY_SHARE, send an empty key_share and generate the X25519
 * share when the server requests it. Options 0 match bhash_tls13_new. */
bhash_tls13 bhash_tls13_new_ex(uintptr_t psk, uintptr_t identity, int64_t identity_length,
                              uintptr_t entropy, bhash_bio input, bhash_bio output,
                              int64_t options);
/*
 * ALPN lists use OpenSSL's wire format, one length byte followed by 1–255
 * opaque bytes per name, with no outer length. The list is copied and may
 * contain up to 1024 bytes. Clients may pass (0, 0) to omit the offer.
 * The server selects its first common protocol and sends alert 120 if the
 * lists have no overlap. A missing offer or an unconfigured server leaves
 * ALPN unset. X.509 tickets bind the selected protocol and reoffer it
 * on resumption. An unselected protocol is omitted from the resumed offer.
 */
bhash_tls13 bhash_tls13_new_alpn(uintptr_t psk, uintptr_t identity, int64_t identity_length,
                                uintptr_t entropy, bhash_bio input, bhash_bio output,
                                int64_t options, uintptr_t protocols, int64_t length);
/* Configure a server once before its first step. Returns 1 on success, 0
 * for invalid input, a wrong phase or repeated configuration. */
int64_t bhash_tls13_server_set_alpn(bhash_tls13 server, uintptr_t protocols, int64_t length);
/* After the handshake or server acceptance of early data, copy the selected
 * name without a length byte or NUL.
 * Pass (0, 0) to query the length. Returns zero if unset, or -1 for an
 * pending negotiation, invalid handle or insufficient output space. */
int64_t bhash_tls13_get_alpn(bhash_tls13 connection, uintptr_t dest, int64_t capacity);
/*
 * Starts a server waiting for ClientHello. Supply a 32-byte external PSK,
 * its 1- to 128-byte binary identity, and 64 fresh bytes of trusted entropy
 * for each connection. BIO ownership rules match bhash_tls13_new.
 * Uses TLS 1.3 with PSK-DHE, X25519, and TLS_CHACHA20_POLY1305_SHA256.
 */
bhash_tls13 bhash_tls13_server_new(uintptr_t psk, uintptr_t identity, int64_t identity_length,
                                  uintptr_t entropy, bhash_bio input, bhash_bio output);
typedef struct {
    uintptr_t der;
    int64_t length;
} bhash_tls13_der_certificate;

/* Explicit TLS 1.2 profile. The client verifies the chain and DNS name or
 * textual IP against a CA file or directory. The server takes the same
 * leaf-first DER array as TLS 1.3 and a DER RSA-2048 or P-256 private key.
 * Both constructors generate fresh randomness and borrow the BIOs.
 * Step, data and shutdown results follow the TLS 1.3 BIO conventions. */
bhash_tls12 bhash_tls12_client_new(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
bhash_tls12 bhash_tls12_server_new(uintptr_t chain, int64_t count,
    uintptr_t key, int64_t key_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls12_step(bhash_tls12 connection);
int64_t bhash_tls12_read(bhash_tls12 connection, uintptr_t dest, int64_t count);
int64_t bhash_tls12_write(bhash_tls12 connection, uintptr_t source, int64_t count);
int64_t bhash_tls12_shutdown(bhash_tls12 connection);
/* IANA suite number after a successful handshake, zero otherwise. */
int64_t bhash_tls12_get_cipher(bhash_tls12 connection);
void bhash_tls12_free(bhash_tls12 connection);

/* DTLS 1.2, one association per UDP peer. The caller owns the socket and
 * routes only packets from that peer to the handle. Credentials and name
 * verification use the TLS 1.2 conventions above. */
bhash_dtls12 bhash_dtls12_client_new(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length);
bhash_dtls12 bhash_dtls12_server_new(uintptr_t chain, int64_t count,
    uintptr_t key, int64_t key_length);
/* Feed one complete datagram. Returns 1 for progress, 0 for discarded
 * packets (including replays and invalid tags), -1 for failure. */
int64_t bhash_dtls12_receive(bhash_dtls12 connection, uintptr_t packet, int64_t length);
/* Drain one outgoing datagram at a time, including immediately after creating
 * a client. Returns byte count, 0 when drained, -2 for insufficient capacity,
 * or -1 on failure. A 1200-byte output buffer suffices. */
int64_t bhash_dtls12_next(bhash_dtls12 connection, uintptr_t dest, int64_t capacity);
/* Supply elapsed monotonic milliseconds since the previous call. Returns
 * 1 when a flight is queued for retransmission, 0 otherwise, -1 on failure. */
int64_t bhash_dtls12_timeout(bhash_dtls12 connection, int64_t elapsed_ms);
/* 0 during handshake, negotiated IANA cipher suite on success, -1 on failure. */
int64_t bhash_dtls12_status(bhash_dtls12 connection);
/* One application datagram per call. Read returns the complete size, 0 if
 * empty, -2 if the buffer is too small, -3 after peer close_notify, -1 on error.
 * Drain each received datagram before feeding another. Write queues 1..1163
 * bytes and returns their count, 0 if busy, -1 for invalid input or state. */
int64_t bhash_dtls12_read(bhash_dtls12 connection, uintptr_t dest, int64_t capacity);
int64_t bhash_dtls12_write(bhash_dtls12 connection, uintptr_t source, int64_t count);
/* Queue close_notify. Returns 1 if queued or already sent, 0 if busy, -1 on error. */
int64_t bhash_dtls12_shutdown(bhash_dtls12 connection);
void bhash_dtls12_free(bhash_dtls12 connection);

/* QUIC v1 over a caller-owned UDP path. One association per peer, TLS 1.3
 * server authentication and a mandatory single ALPN name (raw bytes).
 * Credentials use the TLS 1.2 conventions above. */
bhash_quic bhash_quic_client_new(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, uintptr_t alpn, int64_t alpn_length);
bhash_quic bhash_quic_server_new(uintptr_t chain, int64_t count,
    uintptr_t key, int64_t key_length, uintptr_t alpn, int64_t alpn_length);
/* The original constructors use X25519. The extended forms require the
 * specified group, BHASH_TLS13_X25519, BHASH_TLS13_X25519MLKEM768,
 * BHASH_TLS13_SECP256R1MLKEM768, BHASH_TLS13_SECP384R1MLKEM1024,
 * BHASH_TLS13_MLKEM512, BHASH_TLS13_MLKEM768 or BHASH_TLS13_MLKEM1024.
 * An unsupported group returns zero. */
bhash_quic bhash_quic_client_new_ex(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, uintptr_t alpn, int64_t alpn_length, int64_t group);
bhash_quic bhash_quic_server_new_ex(uintptr_t chain, int64_t count,
    uintptr_t key, int64_t key_length, uintptr_t alpn, int64_t alpn_length, int64_t group);
/* IANA group ID after the handshake, zero before completion or on failure. */
int64_t bhash_quic_get_group(bhash_quic connection);
/* Start a 1-RTT key update after handshake confirmation and an ACK for
 * the current phase. Returns 1 when started or 0 when unavailable. */
int64_t bhash_quic_key_update(bhash_quic connection);
/* Receive one datagram. Returns 1 when processed, 0 when discarded, -1 on
 * failure. Drain next after construction, receive, timeout and writes.
 * Next returns one datagram size, 0 when drained or blocked by congestion
 * or pacing, -2 if capacity < 1200, or -1 on failure. Timeout takes elapsed
 * monotonic milliseconds and returns 1 when recovery work is queued,
 * 0 otherwise, -1 on failure. Drain next even after a pacing-only wakeup. */
/* Path 0 is the original socket/peer tuple. Use a distinct nonnegative
 * ID for each alternate path. After probing, route every datagram using
 * receive_on and next_on. next_on writes an int64_t path on success. */
enum {
    BHASH_QUIC_PATH_UNKNOWN = 0,
    BHASH_QUIC_PATH_PROBING = 1,
    BHASH_QUIC_PATH_VALIDATED = 2,
    BHASH_QUIC_PATH_ACTIVE = 3
};
int64_t bhash_quic_probe(bhash_quic connection, int64_t path);
int64_t bhash_quic_migrate(bhash_quic connection, int64_t path);
int64_t bhash_quic_path_status(bhash_quic connection, int64_t path);
int64_t bhash_quic_receive_on(bhash_quic connection, int64_t path, uintptr_t packet, int64_t length);
int64_t bhash_quic_next_on(bhash_quic connection, uintptr_t dest, int64_t capacity, uintptr_t path);
int64_t bhash_quic_receive(bhash_quic connection, uintptr_t packet, int64_t length);
int64_t bhash_quic_next(bhash_quic connection, uintptr_t dest, int64_t capacity);
int64_t bhash_quic_timeout(bhash_quic connection, int64_t elapsed_ms);

/* Read-only snapshot. Arrays are ordered Initial, Handshake, Application.
 * next_timeout_ms is relative to the last clock update, or -1 when idle.
 * Returns 1 on success or 0 for an invalid connection or destination. */
typedef struct {
    uint64_t congestion_window, slow_start_threshold, bytes_in_flight;
    uint64_t latest_rtt_ms, min_rtt_ms, smoothed_rtt_ms, rtt_variance_ms;
    uint64_t pto_count, probes_sent, pacing_blocks;
    int64_t next_timeout_ms;
    uint64_t flight_bytes[3], packets_acked[3], packets_lost[3];
} bhash_quic_recovery_stats;
int64_t bhash_quic_recovery_info(bhash_quic connection, uintptr_t dest);
/* Status returns 0 during handshake, 1 ready, 2 closed, -1 on failure.
 * Stream 0 has a 32768-byte sliding window in each direction. The client opens
 * it first. Read and write return the byte count, 0 when waiting or -1 on
 * failure. Read returns -2 when the peer's FIN has been consumed. */
int64_t bhash_quic_status(bhash_quic connection);
int64_t bhash_quic_read(bhash_quic connection, uintptr_t dest, int64_t capacity);
int64_t bhash_quic_write(bhash_quic connection, uintptr_t source, int64_t count);
/* Queue stream FIN or connection close, returning 1 on success, -1 on error. */
int64_t bhash_quic_finish(bhash_quic connection);
int64_t bhash_quic_close(bhash_quic connection);
void bhash_quic_free(bhash_quic connection);

enum {
    BHASH_TLS13_SNI_ED25519 = 1,
    BHASH_TLS13_SNI_RSA = 2,
    BHASH_TLS13_SNI_P256 = 3
};

typedef struct {
    uintptr_t dns_name;
    int64_t dns_length;
    const bhash_tls13_der_certificate *certificates;
    int64_t certificate_count;
    uintptr_t key;
    int64_t key_length;
    int64_t key_type;
} bhash_tls13_sni_site;

/*
 * Copy and validate 1–256 sites. Each name must match an exact DNS SAN on
 * its leaf. Names are case-insensitive ASCII without a trailing dot.
 * Duplicate names, invalid chains and mismatched keys return zero. Use
 * the same certificate and key formats as the single-site constructors
 * below, with key_length 32 for a raw Ed25519 seed.
 *
 * The immutable configuration can be shared across connections. Keep it
 * alive until all servers using it have been freed. The first site handles
 * clients without SNI. Unknown names receive unrecognized_name (112).
 * Configure OCSP per site when building the shared configuration.
 * Client certificate verification remains available.
 */
bhash_tls13_sni_config bhash_tls13_sni_config_new(const bhash_tls13_sni_site *sites, int64_t count);
typedef struct {
    const uintptr_t *response_files;
    int64_t response_count;
    uintptr_t ca_der;
    int64_t ca_length;
} bhash_tls13_sni_ocsp;
/*
 * Pass one OCSP entry per site, in the same order. A zero entry disables
 * stapling for that site. Otherwise supply NUL-terminated paths to DER
 * responses in leaf-first order for all non-root certificates and the
 * DER trust anchor. Responses are copied and verified during construction.
 * A failed check rejects the entire configuration. Replace the configuration
 * to refresh responses. A null array is equivalent to sni_config_new.
 */
bhash_tls13_sni_config bhash_tls13_sni_config_new_with_ocsp(const bhash_tls13_sni_site *sites,
                                                          const bhash_tls13_sni_ocsp *ocsp,
                                                          int64_t count);
void bhash_tls13_sni_config_free(bhash_tls13_sni_config config);
bhash_tls13 bhash_tls13_server_new_sni(bhash_tls13_sni_config config, uintptr_t entropy,
                                      bhash_bio input, bhash_bio output);

/*
 * Starts a certificate-authenticated server waiting for ClientHello. The array
 * is in leaf-first order, with its optional intermediates. The leaf must have
 * an Ed25519 public key matching the supplied 32-byte raw Ed25519 seed.
 * All X.509 constructors negotiate ChaCha20-Poly1305, AES-128-GCM or AES-256-GCM.
 * Ticket resumption and early data use the negotiated suite.
 * The certificate list supports Ed25519 and SHA-256 with RSA PKCS #1 v1.5
 * certificate signatures and up to 16000 encoded list bytes.
 * Certificate and seed buffers are read only during this call. Entropy and BIO
 * requirements match bhash_tls13_server_new. Returns zero on invalid input.
 */
bhash_tls13 bhash_tls13_server_new_x509(uintptr_t certificates, int64_t certificate_count,
                                       uintptr_t ed25519_seed, uintptr_t entropy,
                                       bhash_bio input, bhash_bio output);
/*
 * RSA-2048 variant using rsa_pss_rsae_sha256 for TLS CertificateVerify.
 * Pass a leaf-first chain with SHA-256/RSA PKCS #1 v1.5 certificate signatures
 * and the matching unencrypted RSA private key in PKCS #8 or PKCS #1 DER.
 * At most 32 certificates of up to 8192 bytes each, 16000 encoded list bytes
 * overall, and 8192 key bytes. Inputs are copied during construction.
 * Entropy, BIO ownership and failure behavior match bhash_tls13_server_new_x509.
 */
bhash_tls13 bhash_tls13_server_new_x509_rsa(uintptr_t certificates, int64_t certificate_count,
                                           uintptr_t key_der, int64_t key_length, uintptr_t entropy,
                                           bhash_bio input, bhash_bio output);
/*
 * P-256 leaf first, followed by intermediates. The matching private key is
 * SEC1 or unencrypted PKCS#8 DER with the prime256v1 named curve.
 * Uses ecdsa_secp256r1_sha256. Limits and ownership match the RSA variant.
 */
bhash_tls13 bhash_tls13_server_new_x509_p256(uintptr_t certificates, int64_t certificate_count,
                                            uintptr_t key_der, int64_t key_length, uintptr_t entropy,
                                            bhash_bio input, bhash_bio output);
/* TLS 1.3 mldsa44, mldsa65 and mldsa87 (0x0904 through 0x0906). Unencrypted PKCS#8 DER with a 32-byte seed,
 * optionally accompanied by the matching expanded key.
 * Limits and ownership match the RSA variant. */
bhash_tls13 bhash_tls13_server_new_x509_mldsa44(uintptr_t certificates, int64_t certificate_count,
                                               uintptr_t key_der, int64_t key_length, uintptr_t entropy,
                                               bhash_bio input, bhash_bio output);
bhash_tls13 bhash_tls13_server_new_x509_mldsa65(uintptr_t certificates, int64_t certificate_count,
                                               uintptr_t key_der, int64_t key_length, uintptr_t entropy,
                                               bhash_bio input, bhash_bio output);
bhash_tls13 bhash_tls13_server_new_x509_mldsa87(uintptr_t certificates, int64_t certificate_count,
                                               uintptr_t key_der, int64_t key_length, uintptr_t entropy,
                                               bhash_bio input, bhash_bio output);
/*
 * Creates an in-memory server ticket cache with 1 to 1024 entries and a
 * ticket lifetime of 1 to 604800 seconds. Returns zero on failure.
 */
bhash_tls13_server_sessions bhash_tls13_server_sessions_new(int64_t capacity,
                                                            int64_t lifetime_seconds);
void bhash_tls13_server_sessions_free(bhash_tls13_server_sessions sessions);
/*
 * Enables 1-RTT ticket resumption on an X.509 server before its ClientHello
 * is processed, including servers configured for mutual TLS. The caller
 * owns the cache. Keep it alive until attached connections are freed and
 * serialize bhash_tls13_step and bhash_tls13_read across those connections.
 * Returns 1 on success, 0 otherwise.
 */
int64_t bhash_tls13_server_enable_resumption(bhash_tls13 server,
                                             bhash_tls13_server_sessions sessions);
/*
 * Creates a process-local 0-RTT replay cache with 1 to 1024 entries.
 * generation addresses 32 fresh random bytes, copied during the call.
 * Generate new bytes for every new cache, including after a restart.
 * Keep the cache alive until attached connections are freed and serialize
 * bhash_tls13_step across all attached connections. Returns zero on failure.
 */
bhash_tls13_server_replay_cache bhash_tls13_server_replay_cache_new(int64_t capacity,
                                                                   uintptr_t generation);
void bhash_tls13_server_replay_cache_free(bhash_tls13_server_replay_cache replay);
/*
 * Enables stateless tickets on an X.509 server before ClientHello. ticket_key
 * addresses 32 secret random bytes dedicated to stateless session tickets,
 * copied during the call. Lifetime is 1 to 604800 seconds. Share the key
 * across connections under the same service/authentication policy.
 * Mutually exclusive with bhash_tls13_server_enable_resumption.
 * Optional replay protects 0-RTT. Pass zero for 1-RTT resumption only.
 * Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_enable_stateless_tickets(bhash_tls13 server, uintptr_t ticket_key,
                                                     int64_t lifetime_seconds,
                                                     bhash_tls13_server_replay_cache replay);
/*
 * Copies 1 to 4 distinct, contiguous 32-byte secret random keys dedicated
 * to stateless tickets. The first key seals new tickets. All listed keys
 * can open a ticket. Creation returns zero on failure. set_keys replaces
 * the entire list and returns 1 on success or 0 without making changes.
 * Serialize set_keys with bhash_tls13_step, bhash_tls13_read, and other
 * updates on this ring. Keep it alive until attached connections are freed.
 */
bhash_tls13_server_ticket_keyring bhash_tls13_server_ticket_keyring_new(uintptr_t keys,
                                                                       int64_t key_count);
/*
 * Creates a process-local ring with independent keys from the OS entropy API.
 * Both durations are 1 to 604800 seconds, with retention_seconds at most
 * three times rotation_seconds. A key seals tickets for one rotation
 * interval and can open them for the additional retention interval.
 * Ticket operations maintain the ring automatically. Optional maintain
 * also advances an idle ring. Serialize it with step and read on connections
 * using the ring. Creation returns zero on failure. maintain returns 1 if
 * the ring has a current sealing key, 0 otherwise. set_keys applies to
 * manual rings only.
 */
bhash_tls13_server_ticket_keyring bhash_tls13_server_ticket_keyring_new_auto(int64_t rotation_seconds,
                                                                            int64_t retention_seconds);
/*
 * Commit an opaque snapshot atomically and durably, replacing the previous
 * snapshot. Return 1 after success or 0 on failure. The snapshot buffer is
 * valid only during the call. Do not reenter the ring or its connections.
 */
typedef int64_t (*bhash_tls13_server_ticket_store)(uintptr_t context,
                                                   const unsigned char *snapshot, int64_t size);
/*
 * Creates or restores a persistent stateless-ticket 0-RTT replay cache.
 * capacity is 1 to 1024. Supply a dedicated 32-byte wrapping key. Pass
 * snapshot = 0 and size = 0 only for a fresh cache, or pass the last
 * durably committed snapshot with the same capacity and key. A fresh
 * cache creates a random generation. Returns zero on failure.
 * A claim must commit before early data is accepted. Keep one live
 * writer per replay store and serialize attached bhash_tls13_step calls.
 * Do not restore an older snapshot. If the latest state is lost, start
 * a fresh cache so older tickets cannot send early data. The wrapping
 * key is copied and the callback/context must outlive the cache.
 */
bhash_tls13_server_replay_cache bhash_tls13_server_replay_cache_new_persistent(
    int64_t capacity, uintptr_t wrapping_key, uintptr_t snapshot, int64_t size,
    bhash_tls13_server_ticket_store store, uintptr_t context);
/*
 * Creates or restores an automatic ring backed by caller-owned storage.
 * wrapping_key addresses a dedicated 32-byte secret retained across
 * restarts. Pass snapshot = 0 and size = 0 for initial creation only.
 * Otherwise load the latest snapshot and pass its address and size, using
 * the same durations and wrapping key as before. The inputs are used during
 * the call and the wrapping key is copied. Keep store/context available
 * until the ring is freed. Use one ring writer per store.
 * Returns zero on invalid state, clock rollback at startup, or an initial
 * commit failure. Tickets under new keys are issued only after commit.
 * With a volatile replay cache, each ring instance starts a fresh 0-RTT
 * generation. Attach a restored persistent replay cache to keep eligible
 * unused tickets usable for early data across restarts.
 */
bhash_tls13_server_ticket_keyring bhash_tls13_server_ticket_keyring_new_persistent(
    int64_t rotation_seconds, int64_t retention_seconds, uintptr_t wrapping_key,
    uintptr_t snapshot, int64_t size, bhash_tls13_server_ticket_store store, uintptr_t context);
int64_t bhash_tls13_server_ticket_keyring_maintain(bhash_tls13_server_ticket_keyring keyring);
int64_t bhash_tls13_server_ticket_keyring_set_keys(bhash_tls13_server_ticket_keyring keyring,
                                                   uintptr_t keys, int64_t key_count);
void bhash_tls13_server_ticket_keyring_free(bhash_tls13_server_ticket_keyring keyring);
/*
 * Enables stateless tickets on an X.509 server before ClientHello, borrowing
 * the keyring and optional replay cache. Lifetime is 1 to 604800 seconds.
 * Mutually exclusive with the other ticket enable functions. Returns 1
 * on success or 0 on failure.
 */
int64_t bhash_tls13_server_enable_stateless_ticket_keyring(bhash_tls13 server,
                                                            bhash_tls13_server_ticket_keyring keyring,
                                                            int64_t lifetime_seconds,
                                                            bhash_tls13_server_replay_cache replay);
/*
 * Require a stateless HelloRetryRequest cookie before negotiating a server
 * handshake. Call before ClientHello. cookie_key addresses 32 secret random
 * bytes dedicated to retry cookies. peer_binding addresses 32 bytes supplied
 * by the transport to bind the cookie to the peer, service, and policy. Both
 * buffers are used only during the call. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_enable_stateless_retry(bhash_tls13 server, uintptr_t cookie_key,
                                                  uintptr_t peer_binding);
/*
 * Opt in on a ticket-enabled server before processing ClientHello. The
 * limit (0 to 65536 bytes, default 0) is advertised in new tickets. Accepting
 * early data also requires a valid ticket with a nonzero advertised limit
 * at or below this connection's limit. A positive limit with stateless tickets
 * requires an attached replay cache. This also applies to tickets issued
 * after post-handshake authentication. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_set_early_data(bhash_tls13 server, int64_t limit);
/*
 * Require an RSA, P-256 or Ed25519 client leaf on an X.509 server. The peer
 * supplies its intermediates. The verified path must reach the configured CA.
 * Call before processing ClientHello. Supply one self-signed RSA, P-256 or Ed25519 CA in
 * DER form and trusted UTC Unix time in seconds. The CA is read only during
 * this call. With server tickets enabled, resumption can carry forward the
 * authenticated client identity under this same CA. Returns 1 on success,
 * 0 on failure.
 */
int64_t bhash_tls13_server_require_client_cert(bhash_tls13 server, uintptr_t ca_der,
                                               int64_t ca_length, int64_t unix_time);
/*
 * As above, using NUL-terminated UTF-8 paths to a PEM CA bundle, an
 * OpenSSL-style hashed CA directory, or both. Pass zero for both to use
 * system trust. A bundle alone supports tickets scoped to its exact bytes.
 * Directory and system trust require a fresh handshake on each connection.
 */
int64_t bhash_tls13_server_require_client_cert_store(bhash_tls13 server, uintptr_t ca_file,
                                                     uintptr_t ca_path, int64_t unix_time);
/*
 * Enable full client-chain revocation checks after configuring client
 * authentication or enabling post-handshake authentication, before the first
 * handshake step. Supply a NUL-terminated UTF-8 path to a PEM X509 CRL bundle.
 * The server copies the lists and requires a current, signed CRL for every
 * non-root certificate. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_set_client_crl_file(bhash_tls13 server, uintptr_t crl_file);
typedef uintptr_t bhash_tls13_ocsp_cache;
typedef struct {
    bhash_tcp_endpoint endpoint;
    uintptr_t host; /* NUL-terminated HTTP authority, including port if needed */
    uintptr_t path; /* NUL-terminated origin-form path beginning with / */
} bhash_ocsp_responder;

/*
 * One HTTP responder per non-root certificate in leaf-first order. Copies
 * the configuration. Use one cache per chain and serialize access to it.
 * The timeout is a total budget for the entire chain, in milliseconds.
 */
bhash_tls13_ocsp_cache bhash_tls13_ocsp_cache_new(const bhash_ocsp_responder *responders,
                                                 int64_t count, int64_t refresh_before_ms,
                                                 int64_t timeout_ms);
/*
 * Discover one HTTP or HTTPS OCSP URI per certificate in the configured leaf-first
 * server chain before the first step. Omit the trust anchor from the chain.
 * IP literals and localhost work without DNS. For other names, supply a
 * numeric TCP DNS resolver endpoint. Discovery and DNS share timeout_ms.
 * The cache is bound to this chain. Attach it with server_set_ocsp_cache.
 */
bhash_tls13_ocsp_cache bhash_tls13_server_ocsp_cache_from_aia(bhash_tls13 server,
    const bhash_tcp_endpoint *dns, int64_t refresh_before_ms, int64_t timeout_ms);
/*
 * HTTPS uses system trust by default. Before attaching the cache, supply
 * a PEM CA file, hashed CA directory, or both for the HTTPS responder.
 * Paths are copied. The OCSP signing chain uses the separate server root.
 */
int64_t bhash_tls13_ocsp_cache_set_https_trust(bhash_tls13_ocsp_cache cache,
                                               uintptr_t ca_file, uintptr_t ca_path);
void bhash_tls13_ocsp_cache_free(bhash_tls13_ocsp_cache cache);
/*
 * Before the first step, fetch missing or due responses, verify with the
 * supplied DER root and copy the verified staples to the server. May wait
 * for the configured timeout. Returns 1 on success. Abort setup on failure.
 */
int64_t bhash_tls13_server_set_ocsp_cache(bhash_tls13 server, bhash_tls13_ocsp_cache cache,
                                          uintptr_t ca_der, int64_t ca_length);
/*
 * Configure an X.509 server before the first step. Copy 1 to 32 UTF-8 paths
 * to DER OCSP responses in leaf-first certificate order. Send the responses
 * only on a matching client request. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_set_ocsp_files(bhash_tls13 server, uintptr_t response_files,
                                         int64_t response_count);
/*
 * After setting the staples, verify the configured chain and all responses
 * against a DER trust anchor before the first step. This enables ticket
 * issuance and resumption for a stapled connection. Returns 1 on success.
 */
int64_t bhash_tls13_server_verify_ocsp_staples(bhash_tls13 server, uintptr_t ca_der,
                                                int64_t ca_length);
/*
 * Configure offline OCSP for all non-root client certificates, with the same
 * timing and authentication prerequisites as the CRL setter. Pass an array
 * of 1 to 32 uintptr_t entries pointing to NUL-terminated UTF-8 paths to DER
 * OCSP responses. The server copies the responses during this call. Each
 * certificate must have current, authenticated good status. If CRLs are
 * configured, both checks must pass. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_server_set_client_ocsp_files(bhash_tls13 server, uintptr_t response_files,
                                                 int64_t count);
/*
 * Copy 32 bytes of SHA-256 over the authenticated leaf's DER. Returns 1
 * after a full or resumed mTLS handshake or successful post-handshake
 * authentication, or 0 without writing otherwise.
 * The application can use the fingerprint in its authorization policy.
 */
int64_t bhash_tls13_server_client_cert_sha256(bhash_tls13 server, uintptr_t dest);
/* Enable transcript retention on an X.509 server before ClientHello.
 * Returns 1 on success or 0 on failure. The client must also offer support. */
int64_t bhash_tls13_server_enable_post_handshake_auth(bhash_tls13 server);
enum {
    BHASH_TLS13_POST_HANDSHAKE_AUTH_UNAVAILABLE = 0,
    BHASH_TLS13_POST_HANDSHAKE_AUTH_READY = 1,
    BHASH_TLS13_POST_HANDSHAKE_AUTH_PENDING = 2,
    BHASH_TLS13_POST_HANDSHAKE_AUTH_AUTHENTICATED = 3
};
/* The status is ERROR (-1) on failure or if a pending request is interrupted. */
int64_t bhash_tls13_server_post_handshake_auth_status(bhash_tls13 server);
/*
 * Queue a required CertificateRequest on an established, opted-in connection.
 * The peer supplies the intermediates needed to reach the configured CA.
 * Pass a self-signed RSA, P-256 or Ed25519 CA in DER, trusted UTC Unix time in seconds,
 * and a pointer to 24 fresh bytes from a trusted random source. Only one
 * request can be pending. Returns 1 if queued, 0 if unavailable or invalid,
 * or ERROR (-1) on an output failure. Drain output and drive the response
 * with bhash_tls13_read, then check the status before authorizing requests.
 * With resumption enabled, successful authentication can queue a ticket.
 */
int64_t bhash_tls13_server_request_client_cert(bhash_tls13 server, uintptr_t ca_der,
                                               int64_t ca_length, int64_t unix_time,
                                               uintptr_t entropy);
/* As above, with the same trust locations as server_require_client_cert_store. */
int64_t bhash_tls13_server_request_client_cert_store(bhash_tls13 server, uintptr_t ca_file,
                                                     uintptr_t ca_path, int64_t unix_time,
                                                     uintptr_t entropy);
/*
 * Copy the 32-byte fingerprint inherited from the original client certificate
 * when mTLS resumption accepted early data. This can return 1 before Finished.
 * Returns 0 without writing for other handshakes, rejection, or failure.
 * Authorize only replay-safe early operations using this identity.
 */
int64_t bhash_tls13_server_early_client_cert_sha256(bhash_tls13 server, uintptr_t dest);
/*
 * Starts a TLS 1.3 client with a caller-trusted, self-signed CA certificate
 * in DER form and an ASCII DNS name or IPv4 or IPv6 literal. Pass the name
 * without a port, brackets or trailing NUL. DNS SANs may use a wildcard
 * for one complete leftmost label. IP literals require an exact iPAddress
 * SAN and omit SNI. Pass trusted UTC Unix time in seconds.
 * Trust anchor and identity bytes are only read during this call. Entropy and BIO
 * requirements are the same as for bhash_tls13_new. Returns zero on failure.
 */
bhash_tls13 bhash_tls13_new_x509(uintptr_t ca_der, int64_t ca_length, uintptr_t dns_name,
                                int64_t dns_length, int64_t unix_time, uintptr_t entropy,
                                bhash_bio input, bhash_bio output);
/*
 * Options 0 match bhash_tls13_new_x509. Combine DEFER_KEY_SHARE and
 * REQUIRE_OCSP_STAPLE as needed. The latter requests and verifies a current
 * OCSP response for every non-root server certificate. Tickets retain the
 * earliest verified expiry. Early data also requires a ticket that permits it.
 * With BINARY_IP, pass 4 IPv4 or 16 IPv6 bytes in network order in place
 * of the textual reference name. This flag also works with store and ALPN.
 */
bhash_tls13 bhash_tls13_new_x509_ex(uintptr_t ca_der, int64_t ca_length, uintptr_t dns_name,
                                   int64_t dns_length, int64_t unix_time, uintptr_t entropy,
                                   bhash_bio input, bhash_bio output, int64_t options);
/*
 * Use a PEM CA bundle, an OpenSSL-style hashed CA directory, or both.
 * Paths are NUL-terminated UTF-8. Pass zero for both to use native system
 * roots. Explicit paths replace the defaults. Paths are consumed during
 * construction. Other arguments and options match bhash_tls13_new_x509_ex.
 */
bhash_tls13 bhash_tls13_new_x509_store(uintptr_t ca_file, uintptr_t ca_path, uintptr_t dns_name,
                                      int64_t dns_length, int64_t unix_time, uintptr_t entropy,
                                      bhash_bio input, bhash_bio output, int64_t options);
/* Same options as the corresponding X.509 constructors, plus an ALPN list. */
bhash_tls13 bhash_tls13_new_x509_alpn(uintptr_t ca_der, int64_t ca_length, uintptr_t dns_name,
                                     int64_t dns_length, int64_t unix_time, uintptr_t entropy,
                                     bhash_bio input, bhash_bio output, int64_t options,
                                     uintptr_t protocols, int64_t length);
bhash_tls13 bhash_tls13_new_x509_store_alpn(uintptr_t ca_file, uintptr_t ca_path, uintptr_t dns_name,
                                           int64_t dns_length, int64_t unix_time, uintptr_t entropy,
                                           bhash_bio input, bhash_bio output, int64_t options,
                                           uintptr_t protocols, int64_t length);
/*
 * Before the first step of a fresh X.509 client, load a PEM bundle of full
 * CRLs from a NUL-terminated UTF-8 path. Every non-root server certificate
 * requires a current signed CRL. The client keeps its own copy of the path.
 * Resumption rechecks the file and rejects a changed or unavailable bundle
 * before sending ClientHello or early data. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_client_set_server_crl_file(bhash_tls13 client, uintptr_t crl_file);
/*
 * Before the first step of a fresh X.509 client, supply 1 to 32 UTF-8 paths
 * (an array of uintptr_t) to local DER OCSP responses. Every non-root
 * certificate needs authenticated, current good status. If CRLs are also
 * configured, both checks must pass. Paths are copied. Resumption checks
 * the files again before sending any data. Returns 1 on success, 0 on failure.
 */
int64_t bhash_tls13_client_set_server_ocsp_files(bhash_tls13 client, uintptr_t response_files,
                                                  int64_t response_count);
/*
 * Configure a fresh X.509 client before its first step. Pass a leaf-first
 * array of bhash_tls13_der_certificate entries, followed by the issuing
 * intermediates. Omit the trust anchor. Each certificate is limited to 8192
 * bytes and the encoded list to 16000 bytes, with at most 32 entries.
 * Use an Ed25519 seed (32 bytes) or unencrypted RFC 8410 PKCS#8 DER.
 * For RSA-2048 use unencrypted PKCS#8 or PKCS#1 DER.
 * For P-256 use SEC1 or unencrypted PKCS#8 DER with the prime256v1 named curve.
 * The client copies all inputs. Returns 1 on success or 0 on failure.
 */
int64_t bhash_tls13_client_set_certificate(bhash_tls13 client, uintptr_t certificates,
                                          int64_t certificate_count, uintptr_t key_der,
                                          int64_t key_length);
/*
 * Returns 0 when more input is needed, 1 when the handshake is locally
 * complete, 2 when a stateless retry is queued, or -1 on failure. On 2, drain
 * the output BIO and continue on this handle or on a fresh server with the
 * same cookie key, binding, and handshake policy. Preserve unread input and
 * supply fresh connection entropy to a replacement handle.
 * Drain memory output after every call, including
 * when the server has queued its flight while waiting for Client Finished
 * or a HelloRetryRequest while waiting for a second ClientHello. A client
 * can also queue a second ClientHello in response to a HelloRetryRequest.
 * A nonblocking TCP BIO returns WANT_READ or WANT_WRITE when the step
 * must be retried. For a stateless retry (2), flush its queued output as
 * needed before waiting for the second ClientHello.
 */
int64_t bhash_tls13_step(bhash_tls13 connection);
enum {
    BHASH_TLS13_ERROR = -1,
    BHASH_TLS13_CLOSED = -2,
    BHASH_TLS13_TIMEOUT = -10,
    BHASH_TLS13_RETRY_COOKIE = 2,
    BHASH_TLS13_WANT_READ = BHASH_BIO_WANT_READ,
    BHASH_TLS13_WANT_WRITE = BHASH_BIO_WANT_WRITE
};
/*
 * After a successful step, read up to count authenticated plaintext bytes.
 * Returns the byte count, 0 when more wire input is needed, CLOSED after
 * authenticated peer close_notify, or ERROR. A nonblocking TCP BIO can
 * return WANT_READ or WANT_WRITE. A zero-length read returns 0.
 * Reads may queue KeyUpdate responses or alerts in the output BIO.
 * TCP EOF without close_notify returns ERROR. With memory BIOs the caller
 * handles transport EOF as truncation when close_notify has not arrived.
 */
int64_t bhash_tls13_read(bhash_tls13 connection, uintptr_t dest, int64_t count);
/*
 * Queue one application record and return the plaintext byte count accepted,
 * up to 16384. Repeat as needed and drain the output BIO in order. Returns
 * CLOSED after local shutdown or ERROR on failure. WANT_WRITE means no
 * new plaintext was accepted. A positive count consumes that plaintext,
 * even if ciphertext still needs bio_flush. A zero-length write queues nothing.
 */
int64_t bhash_tls13_write(bhash_tls13 connection, uintptr_t source, int64_t count);
/* Send close_notify once. Retry on WANT_WRITE until 1, or stop on ERROR. */
int64_t bhash_tls13_shutdown(bhash_tls13 connection);
/*
 * Transfer ownership of the newest usable ticket processed by read().
 * Returns zero if no ticket is pending. The ticket outlives its connection.
 */
bhash_tls13_session bhash_tls13_take_session(bhash_tls13 client);
/*
 * Copy the SHA-256 fingerprint of the DER client leaf into 32 writable bytes.
 * The connection getter requires a completed handshake. The session getter
 * requires a usable, unconsumed ticket. Return 1 for an mTLS identity or 0
 * without writing dest when no identity is available.
 */
int64_t bhash_tls13_client_cert_sha256(bhash_tls13 client, uintptr_t dest);
int64_t bhash_tls13_session_client_cert_sha256(bhash_tls13_session session, uintptr_t dest);
/*
 * Resume only the same service, trust policy and client identity. Supply the
 * expected 32-byte SHA-256 fingerprint of the client leaf. A mismatch returns
 * zero before queueing a ClientHello or consuming the ticket. Options are 0
 * or BHASH_TLS13_CLIENT_DEFER_KEY_SHARE. Only 1-RTT is available. Otherwise
 * ticket ownership, entropy and BIO requirements match bhash_tls13_resume.
 */
bhash_tls13 bhash_tls13_resume_mtls(bhash_tls13_session session, uintptr_t expected_client_sha256,
                                   uintptr_t entropy, bhash_bio input, bhash_bio output, int64_t options);
/*
 * For tickets without a client identity, queue a resumption-only ClientHello
 * using a ticket from the same authenticated service and trust policy.
 * The ticket retains the negotiated group. Each resumption generates a fresh
 * share. ML-KEM tickets retain the negotiated cipher and may permit early data.
 * Entropy and BIO requirements match bhash_tls13_new.
 * A ClientHello successfully queued consumes the ticket. The caller still
 * frees the session handle. Returns zero if unusable or setup fails. A peer
 * that declines the offered PSK causes the subsequent handshake step to fail.
 */
bhash_tls13 bhash_tls13_resume(bhash_tls13_session session, uintptr_t entropy,
                               bhash_bio input, bhash_bio output);
/* Supports DEFER_KEY_SHARE and EARLY_DATA. With EARLY_DATA, see
 * bhash_tls13_resume_early. Options 0 match bhash_tls13_resume. */
bhash_tls13 bhash_tls13_resume_ex(bhash_tls13_session session, uintptr_t entropy,
                                  bhash_bio input, bhash_bio output, int64_t options);
/* Returns the ticket's 0-RTT byte allowance, or zero for an unusable ticket. */
int64_t bhash_tls13_session_max_early_data(bhash_tls13_session session);
/*
 * Opt in to 0-RTT with a ticket that advertises an allowance. Input, output,
 * ticket ownership, and entropy follow bhash_tls13_resume. Returns zero if
 * the ticket has no allowance or setup fails. Send only replay-safe data.
 */
bhash_tls13 bhash_tls13_resume_early(bhash_tls13_session session, uintptr_t entropy,
                                     bhash_bio input, bhash_bio output);
/*
 * Queue one early record before the first bhash_tls13_step call. Returns up
 * to 16384 accepted plaintext bytes, 0 when the allowance is exhausted or
 * count is zero, or ERROR. Drain the ClientHello and early records in order.
 */
int64_t bhash_tls13_write_early(bhash_tls13 client, uintptr_t source, int64_t count);
/*
 * After calling step, read buffered, accepted 0-RTT plaintext. Returns the
 * byte count, 0 when no early bytes are available, or ERROR on a failed
 * connection or invalid arguments. Bytes can arrive before Client Finished.
 * Handle only replay-safe operations in this data. Use read() for 1-RTT data.
 */
int64_t bhash_tls13_read_early(bhash_tls13 server, uintptr_t dest, int64_t count);
enum {
    BHASH_TLS13_EARLY_NOT_OFFERED = 0,
    BHASH_TLS13_EARLY_PENDING = 1,
    BHASH_TLS13_EARLY_ACCEPTED = 2,
    BHASH_TLS13_EARLY_REJECTED = 3
};
/* Acceptance or rejection is reported only after Finished. No automatic resend. */
int64_t bhash_tls13_early_status(bhash_tls13 connection);
void bhash_tls13_session_free(bhash_tls13_session session);
void bhash_tls13_free(bhash_tls13 connection);

/* TLS 1.3 X.509 group lists contain 1 to 7 distinct BHASH_TLS13 group IDs.
 * Both functions copy the list. The client sends a share for its first group
 * or an empty list with BHASH_TLS13_CLIENT_DEFER_KEY_SHARE. The server
 * chooses its first common group and requests a missing share on retry. */
bhash_tls13 bhash_tls13_new_x509_groups_ex(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output,
    const uint16_t *groups, int64_t count, int64_t options);
int64_t bhash_tls13_server_set_groups(bhash_tls13 server, const uint16_t *groups, int64_t count);
/* Set one to four bits in share_mask. Bit i sends the share for groups[i].
 * All groups are advertised, and shares follow the same order. */
bhash_tls13 bhash_tls13_new_x509_shares(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output,
    const uint16_t *groups, int64_t count, int64_t share_mask);

/* TLS 1.3 pure and hybrid ML-KEM with certificate authentication. The client
 * validates the named host with a CA file or directory and generates its
 * ephemeral keys internally. The server setter requires an X.509 server
 * before its first step. Both endpoints require the selected group in the
 * first hello. The group getter returns the IANA code after the handshake
 * or zero until completion. */
/* Select any of the six ML-KEM groups. Options are zero or
 * BHASH_TLS13_CLIENT_DEFER_KEY_SHARE for an empty first key_share. */
bhash_tls13 bhash_tls13_new_x509_mlkem_ex(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output,
    int64_t group, int64_t options);
/* As above, with a copied ALPN wire list. */
bhash_tls13 bhash_tls13_new_x509_mlkem_alpn(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output,
    int64_t group, int64_t options, uintptr_t protocols, int64_t length);
bhash_tls13 bhash_tls13_new_x509_mlkem512(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_mlkem512(bhash_tls13 server);
bhash_tls13 bhash_tls13_new_x509_mlkem768(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_mlkem768(bhash_tls13 server);
bhash_tls13 bhash_tls13_new_x509_mlkem1024(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_mlkem1024(bhash_tls13 server);
bhash_tls13 bhash_tls13_new_x509_hybrid(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_x25519mlkem768(bhash_tls13 server);
bhash_tls13 bhash_tls13_new_x509_secp256r1mlkem768(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_secp256r1mlkem768(bhash_tls13 server);
bhash_tls13 bhash_tls13_new_x509_secp384r1mlkem1024(uintptr_t file, uintptr_t directory,
    uintptr_t host, int64_t host_length, bhash_bio input, bhash_bio output);
int64_t bhash_tls13_server_use_secp384r1mlkem1024(bhash_tls13 server);
int64_t bhash_tls13_get_group(bhash_tls13 connection);

#ifdef __cplusplus
}
#endif
#endif
