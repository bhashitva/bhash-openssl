#include "internal.h"

struct ssl_method_st { enum role role; int quic, dtls; };
static const SSL_METHOD any = {UNSET, 0, 0}, client = {CLIENT, 0, 0}, server = {SERVER, 0, 0};
static const SSL_METHOD quic_client = {CLIENT, 1, 0}, quic_server = {SERVER, 1, 0};
static const SSL_METHOD dtls_any = {UNSET, 0, 1}, dtls_client = {CLIENT, 0, 1}, dtls_server = {SERVER, 0, 1};
const SSL_METHOD *DTLS_method(void) { return &dtls_any; }
const SSL_METHOD *DTLS_client_method(void) { return &dtls_client; }
const SSL_METHOD *DTLS_server_method(void) { return &dtls_server; }
const SSL_METHOD *OSSL_QUIC_client_method(void) { return &quic_client; }
const SSL_METHOD *OSSL_QUIC_server_method(void) { return &quic_server; }
const SSL_METHOD *TLS_method(void) { return &any; }
const SSL_METHOD *TLS_client_method(void) { return &client; }
const SSL_METHOD *TLS_server_method(void) { return &server; }

struct ssl_cipher_st { int id; const char *name; };
static const SSL_CIPHER suites[] = {
    {4865, "TLS_AES_128_GCM_SHA256"},
    {4866, "TLS_AES_256_GCM_SHA384"},
    {4867, "TLS_CHACHA20_POLY1305_SHA256"},
    // TLS 1.2 mask bits in the order used by बारहसंकुलमुखौटा.
    {0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256"},
    {0xC02F, "ECDHE-RSA-AES128-GCM-SHA256"},
    {0xC02C, "ECDHE-ECDSA-AES256-GCM-SHA384"},
    {0xC030, "ECDHE-RSA-AES256-GCM-SHA384"},
    {0xCCA9, "ECDHE-ECDSA-CHACHA20-POLY1305"},
    {0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305"}
};

enum { TLS12_FIRST = 3, TLS12_COUNT = sizeof(suites) / sizeof(*suites) - TLS12_FIRST };

struct protocols {
    unsigned char list[1024];
    unsigned int length;
};

struct verification {
    int mode, depth;
    SSL_verify_cb callback;
};

struct response_files {
    char *paths[32];
    size_t count;
};

// Sessions retain a scope token instead of keeping their owning cache alive.
struct session_scope { atomic_uint refs; };
enum { CACHE_CAPACITY = 64 };

struct ssl_ctx_st {
    atomic_uint refs;
    atomic_uint cache_lock, cached;
    struct session_scope *scope;
    SSL_SESSION *cache[CACHE_CAPACITY];
    unsigned next_slot;
    long cache_mode;
    uint64_t options;
    unsigned char ticket12_key[32];
    unsigned int ticket12_generation;
    int ticket12_key_ready;
    SSL_new_session_cb new_cb;
    SSL_remove_session_cb remove_cb;
    SSL_get_session_cb get_cb;
    uint32_t early_limit;
    unsigned int trust_generation;
    const SSL_METHOD *method;
    int cipher, cipher12, minimum, maximum;
    uint16_t groups[7], groups12[2];
    int group12_count;
    int group_count, share_mask, tuple_ends;
    struct verification verify;
    X509_VERIFY_PARAM param;
    X509_STORE store;
    int status_mode, post_handshake_auth;
    int (*status_cb)(SSL *, void *);
    void *status_arg;
    struct response_files staples, offline;
    X509 *certs[32];
    size_t count;
    EVP_PKEY *key;
    struct protocols alpn;
    int (*servername)(SSL *, int *, void *);
    void *servername_arg;
    SSL_CTX_alpn_select_cb_func select;
    void *arg;
};

struct ssl_session_st {
    atomic_uint refs, used;
    bhash_tls13_session ticket;
    struct session_scope *scope;
    unsigned char id[SSL_MAX_SSL_SESSION_ID_LENGTH];
    unsigned int id_size;
    int version;
    uint64_t expires_ms;
    size_t record_size;
    const unsigned char *wire_ticket;
    size_t ticket_size;
    unsigned long lifetime_hint;
    X509 *peer;
    X509_VERIFY_PARAM param;
    struct verification verify;
    char sni[254];
    uint32_t early_limit;
    unsigned int trust_generation;
    uint16_t group;
    int cipher;
    int quic;
    uint64_t transport[8];
    unsigned char selected[255];
    unsigned int selected_size;
    // Server records are immutable snapshots. Only the native core interprets their contents.
    unsigned char record[];
};

struct peer_identity {
    X509 *leaf;
    STACK_OF(X509) *chain, *verified;
};

enum post_auth_state { PHA_IDLE, PHA_SCHEDULED, PHA_QUEUED, PHA_WAITING };

struct ssl_st {
    atomic_uint refs;
    SSL *parent, *connections, *next;
    int listener, listening, pumping, blocking, stream, accepted;
    uint64_t stream_id, stream_error;
    int stream_mode, stream_policy, explicit_streams;
    SSL_SESSION *session, *issued, *lookup;
    uint32_t early_limit, early_sent;
    int early_write, early_read, early_finished, reused, early_limit_set;
    SSL_CTX *ctx, *initial_ctx;
    enum role role;
    struct verification verify;
    BIO *input, *output;
    X509_VERIFY_PARAM param;
    uint64_t verify_error;
    int status_mode, status_active;
    unsigned char *response;
    int response_length;
    char *sni;
    char server_name[254];
    int selecting;
    struct protocols alpn;
    unsigned char selected[255];
    unsigned int selected_size;
    uintptr_t tls;
    struct quic_transport *quic;
    struct dtls_transport *dtls;
    int version, negotiate, range_cipher12, tickets_enabled;
    uint64_t options;
    struct peer_identity identity, candidate;
    int verifying, post_handshake_auth, client_requested;
    enum post_auth_state post_auth;
    const SSL_CIPHER *cipher;
    int error, failed, sent;
    int key_update, update_queued;
    const unsigned char *write_data;
    int write_size, written;
};

SSL_CTX *SSL_CTX_new(const SSL_METHOD *method) {
    if (!method) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    SSL_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    ctx->scope = malloc(sizeof(*ctx->scope));
    if (!ctx->scope) {
        free(ctx);
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&ctx->scope->refs, 1);
    ctx->cache_mode = SSL_SESS_CACHE_SERVER;
    atomic_init(&ctx->refs, 1);
    atomic_init(&ctx->cache_lock, 0);
    atomic_init(&ctx->cached, 0);
    ctx->method = method;
    ctx->cipher12 = method->dtls ? 3 : (1 << TLS12_COUNT) - 1;
    ctx->groups12[0] = BHASH_TLS13_X25519;
    ctx->groups12[1] = 0x0017;
    ctx->group12_count = method->dtls ? 1 : 2;
    // Preserve the original QUIC client profile unless the caller opts
    // into a different suite or the TLS 1.3 suite list.
    if (method == &quic_client) ctx->cipher = suites[0].id;
    ctx->store.ctx = ctx;
    ctx->verify.depth = -1;
    return ctx;
}

int SSL_CTX_up_ref(SSL_CTX *ctx) {
    if (!ctx) return 0;
    atomic_fetch_add(&ctx->refs, 1);
    return 1;
}

static void clear_chain(SSL_CTX *ctx) {
    while (ctx->count) X509_free(ctx->certs[--ctx->count]);
}

static void clear_files(struct response_files *files) {
    while (files->count) free(files->paths[--files->count]);
}

static void free_scope(struct session_scope *scope) {
    if (atomic_fetch_sub(&scope->refs, 1) == 1) free(scope);
}

void SSL_CTX_free(SSL_CTX *ctx) {
    if (!ctx || atomic_fetch_sub(&ctx->refs, 1) != 1) return;
    SSL_CTX_flush_sessions_ex(ctx, 0);
    free_scope(ctx->scope);
    clear_chain(ctx);
    EVP_PKEY_free(ctx->key);
    clear_store(&ctx->store);
    clear_files(&ctx->staples);
    clear_files(&ctx->offline);
    compat_clear(ctx->ticket12_key, sizeof(ctx->ticket12_key));
    free(ctx);
}

uint64_t SSL_CTX_set_options(SSL_CTX *ctx, uint64_t options) {
    return ctx ? (ctx->options |= options & SSL_OP_NO_TICKET) : 0;
}

uint64_t SSL_CTX_clear_options(SSL_CTX *ctx, uint64_t options) {
    return ctx ? (ctx->options &= ~options) : 0;
}

uint64_t SSL_CTX_get_options(const SSL_CTX *ctx) { return ctx ? ctx->options : 0; }

uint64_t SSL_set_options(SSL *ssl, uint64_t options) {
    return ssl ? (ssl->options |= options & SSL_OP_NO_TICKET) : 0;
}

uint64_t SSL_clear_options(SSL *ssl, uint64_t options) {
    return ssl ? (ssl->options &= ~options) : 0;
}

uint64_t SSL_get_options(const SSL *ssl) { return ssl ? ssl->options : 0; }

static int supported_version(const SSL_CTX *ctx, int version) {
    if (ctx->method->dtls) return !version || version == DTLS1_2_VERSION;
    return !version || version == TLS1_2_VERSION || version == TLS1_3_VERSION;
}

int SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version) {
    if (!ctx || !supported_version(ctx, version)) return compat_error(BAD_CONFIGURATION);
    ctx->minimum = version;
    return 1;
}

int SSL_CTX_set_max_proto_version(SSL_CTX *ctx, int version) {
    if (!ctx || !supported_version(ctx, version)) return compat_error(BAD_CONFIGURATION);
    ctx->maximum = version;
    return 1;
}

int SSL_CTX_get_min_proto_version(const SSL_CTX *ctx) { return ctx ? ctx->minimum : 0; }
int SSL_CTX_get_max_proto_version(const SSL_CTX *ctx) { return ctx ? ctx->maximum : 0; }

static int tls12_mask(int id) {
    for (int i = 0; i < TLS12_COUNT; ++i)
        if (suites[TLS12_FIRST + i].id == id) return 1 << i;
    return 0;
}

int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *names) {
    if (!ctx || !names) return compat_error(BAD_ARGUMENT);
    int mask = 0;
    while (*names) {
        size_t length = strcspn(names, ":");
        int i = 0;
        for (; i < TLS12_COUNT; ++i) {
            const char *name = suites[TLS12_FIRST + i].name;
            if (length == strlen(name) && !strncmp(names, name, length)) break;
        }
        if (i == TLS12_COUNT) return compat_error(BAD_CONFIGURATION);
        mask |= 1 << i;
        names += length;
        if (*names && !*++names) return compat_error(BAD_CONFIGURATION);
    }
    if (ctx->method->dtls) mask &= 3;
    if (!mask) return compat_error(BAD_CONFIGURATION);
    ctx->cipher12 = mask;
    return 1;
}

static const struct {
    const char *name;
    uint16_t id;
} tls_groups[] = {
    {"X25519", BHASH_TLS13_X25519},
    {"P-256", 0x0017},
    {"MLKEM512", BHASH_TLS13_MLKEM512},
    {"MLKEM768", BHASH_TLS13_MLKEM768},
    {"MLKEM1024", BHASH_TLS13_MLKEM1024},
    {"X25519MLKEM768", BHASH_TLS13_X25519MLKEM768},
    {"SecP256r1MLKEM768", BHASH_TLS13_SECP256R1MLKEM768},
    {"SecP384r1MLKEM1024", BHASH_TLS13_SECP384R1MLKEM1024}
};

int SSL_CTX_set1_groups_list(SSL_CTX *ctx, const char *groups) {
    if (!ctx || !groups) return compat_error(BAD_ARGUMENT);
    // Expand the TLS preset through the same parser as an explicit list.
    // P-256 preserves the TLS 1.2 fallback and is filtered out for TLS 1.3.
    if (!ctx->method->quic && !ctx->method->dtls && !strcmp(groups, "DEFAULT"))
        groups = "*X25519MLKEM768:*X25519:P-256";
    uint16_t ids[sizeof(tls_groups) / sizeof(tls_groups[0])];
    int count = 0, shares = 0, share_mask = 0, tuple_ends = 0;
    for (;;) {
        if (*groups == '*') {
            if (++shares > 4 && ctx->method->role != SERVER) return compat_error(BAD_CONFIGURATION);
            share_mask |= 1 << count;
            groups++;
        }
        size_t length = strcspn(groups, ":/");
        uint16_t id = 0;
        for (size_t i = 0; i < sizeof(tls_groups) / sizeof(tls_groups[0]); i++) {
            if (strlen(tls_groups[i].name) == length && !memcmp(groups, tls_groups[i].name, length)) {
                id = tls_groups[i].id;
                break;
            }
        }
        if ((length == 9 && !memcmp(groups, "secp256r1", length)) ||
            (length == 10 && !memcmp(groups, "prime256v1", length))) id = 0x0017;
        if (!id || count >= (int)(sizeof(ids) / sizeof(ids[0]))) return compat_error(BAD_CONFIGURATION);
        for (int i = 0; i < count; i++)
            if (ids[i] == id) return compat_error(BAD_CONFIGURATION);
        ids[count++] = id;
        if (!groups[length]) break;
        if (groups[length] == '/') tuple_ends |= 1 << (count - 1);
        groups += length + 1;
    }
    // Filter the ordered list by protocol. P-256 is a TLS 1.2 group here.
    uint16_t classical[2];
    int n12 = 0, n13 = 0, mask13 = 0, ends13 = 0;
    for (int i = 0; i < count; ++i) {
        if (ids[i] == BHASH_TLS13_X25519 || ids[i] == 0x0017) classical[n12++] = ids[i];
        if (ids[i] == 0x0017) {
            if (ctx->method->quic) return compat_error(BAD_CONFIGURATION);
            continue;
        }
        if (share_mask & (1 << i)) mask13 |= 1 << n13;
        if (tuple_ends & (1 << i)) ends13 |= 1 << n13;
        ids[n13++] = ids[i];
    }
    if (ctx->method->dtls) {
        if (!n12 || (n12 == 1 && classical[0] != BHASH_TLS13_X25519)) return compat_error(BAD_CONFIGURATION);
        classical[0] = BHASH_TLS13_X25519;
        n12 = 1;
    }
    memcpy(ctx->groups12, classical, n12 * sizeof(*classical));
    ctx->group12_count = n12;
    memcpy(ctx->groups, ids, n13 * sizeof(*ids));
    ctx->group_count = n13;
    ctx->share_mask = mask13 ? mask13 : 1;
    ctx->tuple_ends = ends13;
    return 1;
}

const char *SSL_get0_group_name(SSL *ssl) {
    if (!ssl || !ssl->cipher || ssl->failed) return NULL;
    int64_t id = ssl->quic ? bhash_quic_get_group(ssl->quic->conn) :
        bhash_tls13_get_group(ssl->tls);
    for (size_t i = 0; i < sizeof(tls_groups) / sizeof(tls_groups[0]); i++)
        if (tls_groups[i].id == id) return tls_groups[i].name;
    return NULL;
}

int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *names) {
    if (!ctx || !names) return compat_error(BAD_ARGUMENT);
    if (!strcmp(names, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")) {
        ctx->cipher = 0;
        return 1;
    }
    for (size_t i = 0; i < 3; i++) {
        if (!strcmp(names, suites[i].name)) {
            ctx->cipher = suites[i].id;
            return 1;
        }
    }
    return compat_error(BAD_CONFIGURATION);
}

void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb callback) {
    if (ctx) {
        ctx->verify.mode = mode;
        ctx->verify.callback = callback;
    }
}

SSL_verify_cb SSL_CTX_get_verify_callback(const SSL_CTX *ctx) { return ctx ? ctx->verify.callback : NULL; }

int SSL_CTX_get_verify_mode(const SSL_CTX *ctx) { return ctx ? ctx->verify.mode : SSL_VERIFY_NONE; }

void SSL_CTX_set_verify_depth(SSL_CTX *ctx, int depth) {
    if (ctx) ctx->verify.depth = depth;
}

int SSL_CTX_get_verify_depth(const SSL_CTX *ctx) { return ctx ? ctx->verify.depth : -1; }

void SSL_CTX_set_post_handshake_auth(SSL_CTX *ctx, int val) {
    if (ctx) ctx->post_handshake_auth = val != 0;
}

void SSL_set_post_handshake_auth(SSL *ssl, int val) {
    if (ssl && !ssl->tls) ssl->post_handshake_auth = val != 0;
}

void SSL_set_verify(SSL *ssl, int mode, SSL_verify_cb callback) {
    if (ssl && !ssl->tls) {
        ssl->verify.mode = mode;
        if (callback) ssl->verify.callback = callback;
    }
}

SSL_verify_cb SSL_get_verify_callback(const SSL *ssl) { return ssl ? ssl->verify.callback : NULL; }

int SSL_get_verify_mode(const SSL *ssl) { return ssl ? ssl->verify.mode : SSL_VERIFY_NONE; }

void SSL_set_verify_depth(SSL *ssl, int depth) {
    if (ssl && !ssl->tls) ssl->verify.depth = depth;
}

int SSL_get_verify_depth(const SSL *ssl) { return ssl ? ssl->verify.depth : -1; }

static char *copy_string(const char *text) {
    if (!text) return NULL;
    size_t length = strlen(text) + 1;
    char *copy = malloc(length);
    if (copy) memcpy(copy, text, length);
    return copy;
}

static int set_trust(X509_STORE *store, const char *file, const char *directory) {
    if (!store || !bhash_compat_trust((uintptr_t)file, (uintptr_t)directory))
        return compat_error(BAD_TRUST);
    char *f = copy_string(file), *d = copy_string(directory);
    if ((file && !f) || (directory && !d)) {
        free(f);
        free(d);
        return compat_error(NO_MEMORY);
    }
    free(store->file);
    free(store->directory);
    store->file = f;
    store->directory = d;
    if (store->ctx) store->ctx->trust_generation++;
    return 1;
}

int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *file, const char *directory) {
    return ctx && X509_STORE_load_locations(&ctx->store, file, directory);
}

int X509_STORE_load_locations(X509_STORE *store, const char *file, const char *directory) {
    return (file || directory) ? set_trust(store, file, directory) : compat_error(BAD_ARGUMENT);
}

int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx) { return ctx && set_trust(&ctx->store, NULL, NULL); }

X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *ctx) {
    return ctx ? (X509_STORE *)&ctx->store : NULL;
}

X509_VERIFY_PARAM *SSL_CTX_get0_param(SSL_CTX *ctx) { return ctx ? &ctx->param : NULL; }

int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM *param, unsigned long flags) {
    if (!param || param->locked || (flags & ~(X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL)))
        return compat_error(BAD_CONFIGURATION);
    param->verify_flags |= flags;
    return 1;
}

int X509_VERIFY_PARAM_clear_flags(X509_VERIFY_PARAM *param, unsigned long flags) {
    if (!param || param->locked) return compat_error(BAD_CONFIGURATION);
    param->verify_flags &= ~flags;
    return 1;
}

unsigned long X509_VERIFY_PARAM_get_flags(const X509_VERIFY_PARAM *param) {
    return param ? param->verify_flags : 0;
}

int X509_STORE_set_flags(X509_STORE *store, unsigned long flags) {
    return store && X509_VERIFY_PARAM_set_flags(store->ctx ? &store->ctx->param : &store->param, flags);
}

int X509_STORE_add_crl(X509_STORE *store, X509_CRL *crl) {
    if (!store || !crl || store->list_count == 32) return compat_error(BAD_REVOCATION);
    atomic_fetch_add(&crl->refs, 1);
    store->lists[store->list_count++] = crl;
    return 1;
}

int X509_STORE_load_file(X509_STORE *store, const char *path) {
    if (!store || !path || !*path || store->file_count == 32) return compat_error(BAD_ARGUMENT);
    if (!bhash_compat_crls(0, (uintptr_t)path, 0, 0, 0, 0, 0))
        return set_trust(store, path, store->directory);
    char *copy = copy_string(path);
    if (!copy) return compat_error(NO_MEMORY);
    store->files[store->file_count++] = copy;
    return 1;
}

static int set_files(struct response_files *files, const char *const *paths, size_t count) {
    if (count > 32 || (count && !paths)) return compat_error(BAD_ARGUMENT);
    struct response_files replacement = {0};
    for (size_t i = 0; i < count; i++) {
        if (!paths[i] || !*paths[i] || strlen(paths[i]) >= 4096) {
            clear_files(&replacement);
            return compat_error(BAD_ARGUMENT);
        }
        char *copy = copy_string(paths[i]);
        if (!copy) {
            clear_files(&replacement);
            return compat_error(NO_MEMORY);
        }
        replacement.paths[replacement.count++] = copy;
    }
    clear_files(files);
    *files = replacement;
    return 1;
}

int bhash_SSL_CTX_set_ocsp_staple_files(SSL_CTX *ctx, const char *const *files, size_t count) {
    return ctx && ctx->method->role != CLIENT && set_files(&ctx->staples, files, count);
}

int bhash_SSL_CTX_set_peer_ocsp_files(SSL_CTX *ctx, const char *const *files, size_t count) {
    return ctx && set_files(&ctx->offline, files, count);
}

int bhash_SSL_CTX_require_ocsp_staple(SSL_CTX *ctx, int required) {
    if (!ctx || ctx->method->role == SERVER) return compat_error(BAD_CONFIGURATION);
    ctx->status_mode = required ? 2 : 0;
    return 1;
}

long SSL_CTX_set_tlsext_status_cb(SSL_CTX *ctx, int (*callback)(SSL *, void *)) {
    if (!ctx) return 0;
    ctx->status_cb = callback;
    return 1;
}

long SSL_CTX_get_tlsext_status_cb(SSL_CTX *ctx, int (**callback)(SSL *, void *)) {
    if (!ctx || !callback) return 0;
    *callback = ctx->status_cb;
    return 1;
}

long SSL_CTX_set_tlsext_status_arg(SSL_CTX *ctx, void *arg) {
    if (!ctx) return 0;
    ctx->status_arg = arg;
    return 1;
}

long SSL_CTX_get_tlsext_status_arg(SSL_CTX *ctx, void **arg) {
    if (!ctx || !arg) return 0;
    *arg = ctx->status_arg;
    return 1;
}

long SSL_CTX_set_tlsext_status_type(SSL_CTX *ctx, int type) {
    if (!ctx || type != TLSEXT_STATUSTYPE_ocsp) return 0;
    if (!ctx->status_mode) ctx->status_mode = 1;
    return 1;
}

long SSL_CTX_get_tlsext_status_type(SSL_CTX *ctx) {
    return ctx && ctx->status_mode ? TLSEXT_STATUSTYPE_ocsp : -1;
}

long SSL_set_tlsext_status_type(SSL *ssl, int type) {
    if (!ssl || ssl->tls || type != TLSEXT_STATUSTYPE_ocsp) return 0;
    if (!ssl->status_mode) ssl->status_mode = 1;
    return 1;
}

long SSL_get_tlsext_status_type(const SSL *ssl) {
    return ssl && ssl->status_mode ? TLSEXT_STATUSTYPE_ocsp : -1;
}

long SSL_set_tlsext_status_ocsp_resp(SSL *ssl, unsigned char *response, int length) {
    if (!ssl || ssl->role == CLIENT || (ssl->tls && !ssl->status_active) ||
        !response || length <= 0 || length > 16384) return 0;
    if (response != ssl->response) OPENSSL_free(ssl->response);
    ssl->response = response;
    ssl->response_length = length;
    return 1;
}

long SSL_get_tlsext_status_ocsp_resp(const SSL *ssl, unsigned char **response) {
    if (response) *response = ssl ? ssl->response : NULL;
    return ssl && ssl->response ? ssl->response_length : -1;
}

X509 *SSL_get_certificate(const SSL *ssl) {
    return ssl && ssl->ctx->count ? ssl->ctx->certs[0] : NULL;
}

int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *cert) {
    if (!ctx || !X509_up_ref(cert)) return compat_error(BAD_CERT);
    clear_chain(ctx);
    ctx->certs[ctx->count++] = cert;
    ctx->trust_generation++;
    return 1;
}

int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *key) {
    if (!ctx || !key || !key->der || !EVP_PKEY_up_ref(key)) return compat_error(BAD_KEY);
    EVP_PKEY_free(ctx->key);
    ctx->key = key;
    ctx->trust_generation++;
    return 1;
}

int SSL_CTX_check_private_key(const SSL_CTX *ctx) {
    return ctx && compat_check_identity(ctx->certs, ctx->count, ctx->key, ctx->method->role);
}

static unsigned char *read_file(const char *path, int *length) {
    const int limit = 65536;
    unsigned char *bytes = malloc(limit);
    if (!bytes) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    int64_t size = bhash_compat_file((uintptr_t)path, (uintptr_t)bytes, limit);
    if (size <= 0) {
        compat_clear(bytes, limit);
        free(bytes);
        compat_error(BAD_BIO);
        return NULL;
    }
    *length = (int)size;
    return bytes;
}

static int load_certs(SSL_CTX *ctx, const char *path, int type, int chain) {
    if (!ctx) return compat_error(BAD_ARGUMENT);
    int length;
    unsigned char *bytes = read_file(path, &length);
    if (!bytes) return 0;
    X509 *certs[32];
    size_t count = 0;
    int ok = 0;
    if (type == SSL_FILETYPE_ASN1) {
        const unsigned char *cursor = bytes;
        X509 *cert = d2i_X509(NULL, &cursor, length);
        if (cert) certs[count++] = cert;
        ok = cert && cursor == bytes + length;
    } else if (type == SSL_FILETYPE_PEM) {
        BIO *bio = BIO_new_mem_buf(bytes, length);
        while (bio && count < 32) {
            char *tail;
            long remaining = BIO_get_mem_data(bio, &tail);
            while (remaining && *tail && strchr(" \t\r\n", *tail)) {
                tail++;
                remaining--;
            }
            if (!remaining) {
                ok = count != 0;
                break;
            }
            X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            if (!cert) break;
            certs[count++] = cert;
            if (!chain) {
                ok = 1;
                break;
            }
        }
        BIO_free(bio);
    }
    free(bytes);
    if (!ok) {
        while (count) X509_free(certs[--count]);
        return compat_error(BAD_CERT);
    }
    clear_chain(ctx);
    memcpy(ctx->certs, certs, count * sizeof(*certs));
    ctx->count = count;
    ctx->trust_generation++;
    return 1;
}

int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *path, int type) {
    return load_certs(ctx, path, type, 0);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *path) {
    return load_certs(ctx, path, SSL_FILETYPE_PEM, 1);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *path, int type) {
    if (!ctx) return compat_error(BAD_ARGUMENT);
    int length;
    unsigned char *bytes = read_file(path, &length);
    if (!bytes) return 0;
    EVP_PKEY *key = NULL;
    if (type == SSL_FILETYPE_ASN1) key = compat_key(bytes, length);
    if (type == SSL_FILETYPE_PEM) {
        BIO *bio = BIO_new_mem_buf(bytes, length);
        key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
    }
    compat_clear(bytes, length);
    free(bytes);
    if (!key) return compat_error(BAD_KEY);
    EVP_PKEY_free(ctx->key);
    ctx->key = key;
    ctx->trust_generation++;
    return 1;
}

static int valid_list(const unsigned char *list, unsigned int length) {
    if (!list || !length) return 0;
    for (unsigned int i = 0; i < length;) {
        unsigned int n = list[i++];
        if (!n || n > length - i) return 0;
        i += n;
    }
    return 1;
}

static int set_alpn(struct protocols *alpn, const unsigned char *list, unsigned int length) {
    if (length > sizeof(alpn->list) || (length && !valid_list(list, length))) {
        compat_error(BAD_CONFIGURATION);
        return 1;
    }
    if (length) memcpy(alpn->list, list, length);
    alpn->length = length;
    return 0;
}

int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *list, unsigned int length) {
    return !ctx || set_alpn(&ctx->alpn, list, length);
}

int SSL_set_alpn_protos(SSL *ssl, const unsigned char *list, unsigned int length) {
    return !ssl || ssl->tls || (ssl->quic && ssl->quic->conn) || set_alpn(&ssl->alpn, list, length);
}

long SSL_CTX_set_tlsext_servername_callback(SSL_CTX *ctx, int (*callback)(SSL *, int *, void *)) {
    if (!ctx) return 0;
    ctx->servername = callback;
    return 1;
}

long SSL_CTX_set_tlsext_servername_arg(SSL_CTX *ctx, void *arg) {
    if (!ctx) return 0;
    ctx->servername_arg = arg;
    return 1;
}

void SSL_CTX_set_alpn_select_cb(SSL_CTX *ctx, SSL_CTX_alpn_select_cb_func callback, void *arg) {
    ctx->select = callback;
    ctx->arg = arg;
}

int SSL_select_next_proto(unsigned char **out, unsigned char *outlen,
    const unsigned char *server_list, unsigned int serverlen,
    const unsigned char *client_list, unsigned int clientlen) {
    *out = NULL;
    *outlen = 0;
    if (!valid_list(client_list, clientlen)) return OPENSSL_NPN_NO_OVERLAP;
    *out = (unsigned char *)client_list + 1;
    *outlen = client_list[0];
    if (!valid_list(server_list, serverlen)) return OPENSSL_NPN_NO_OVERLAP;
    for (unsigned int i = 0; i < serverlen; i += server_list[i] + 1) {
        for (unsigned int j = 0; j < clientlen; j += client_list[j] + 1) {
            if (server_list[i] == client_list[j] &&
                !memcmp(server_list + i + 1, client_list + j + 1, server_list[i])) {
                *out = (unsigned char *)server_list + i + 1;
                *outlen = server_list[i];
                return OPENSSL_NPN_NEGOTIATED;
            }
        }
    }
    return OPENSSL_NPN_NO_OVERLAP;
}

static void certificate_chain(const SSL_CTX *ctx, bhash_tls13_der_certificate *chain) {
    for (size_t i = 0; i < ctx->count; i++)
        chain[i] = (bhash_tls13_der_certificate){(uintptr_t)ctx->certs[i]->der, ctx->certs[i]->length};
}

static int staple_site(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    ssl->status_mode = (int)bhash_compat_status_requested(ssl->tls);
    if (!ssl->status_mode) return 1;
    if (ctx->status_cb) {
        ssl->status_active = 1;
        int result = ctx->status_cb(ssl, ctx->status_arg);
        ssl->status_active = 0;
        if (result == SSL_TLSEXT_ERR_NOACK) return 1;
        if (result != SSL_TLSEXT_ERR_OK || !ssl->response) return 0;
    }
    if (!ssl->response && !ctx->staples.count) return 1;
    uintptr_t paths[32];
    for (size_t i = 0; i < ctx->staples.count; i++) paths[i] = (uintptr_t)ctx->staples.paths[i];
    return (int)bhash_compat_staple(ssl->tls, (uintptr_t)ctx->store.file, (uintptr_t)ctx->store.directory,
        (uintptr_t)paths, ssl->response ? 1 : ctx->staples.count,
        (uintptr_t)ssl->response, ssl->response_length,
        ssl->response || (ssl->version == TLS1_2_VERSION && ctx->staples.count == 1));
}

static int enable_tickets(SSL *ssl);

static int64_t select_site(uintptr_t context, const unsigned char *name, int64_t length,
                           unsigned char *unused) {
    (void)unused;
    SSL *ssl = (SSL *)context;
    SSL_CTX *ctx = ssl->ctx;
    if (length < 0 || length >= (int64_t)sizeof(ssl->server_name)) return -SSL_AD_INTERNAL_ERROR;
    if (length) memcpy(ssl->server_name, name, (size_t)length);
    ssl->server_name[length] = 0;
    int result = SSL_TLSEXT_ERR_NOACK;
    if (ctx->servername) {
        int alert = SSL_AD_UNRECOGNIZED_NAME;
        ssl->selecting = 1;
        result = ctx->servername(ssl, &alert, ctx->servername_arg);
        ssl->selecting = 0;
        if (result == SSL_TLSEXT_ERR_ALERT_FATAL)
            return alert > 0 && alert <= 255 ? -alert : -SSL_AD_INTERNAL_ERROR;
        if (result == SSL_TLSEXT_ERR_ALERT_WARNING) result = SSL_TLSEXT_ERR_NOACK;
        if (result != SSL_TLSEXT_ERR_OK && result != SSL_TLSEXT_ERR_NOACK)
            return -SSL_AD_INTERNAL_ERROR;
    }
    ctx = ssl->ctx;
    if (!ctx->key || !ctx->count) return -SSL_AD_HANDSHAKE_FAILURE;
    bhash_tls13_der_certificate chain[32];
    certificate_chain(ctx, chain);
    if (!bhash_compat_server_identity(ssl->tls, (uintptr_t)chain, ctx->count,
                                      (uintptr_t)ctx->key->der, ctx->key->der_length))
        return -SSL_AD_INTERNAL_ERROR;
    if (!staple_site(ssl)) return -SSL_AD_BAD_CERTIFICATE_STATUS_RESPONSE;
    if (ssl->version == TLS1_2_VERSION && !enable_tickets(ssl)) return -SSL_AD_INTERNAL_ERROR;
    return result == SSL_TLSEXT_ERR_OK;
}

static int64_t select_alpn(uintptr_t context, const unsigned char *input, int64_t length,
                           unsigned char *output) {
    SSL *ssl = (SSL *)context;
    if (!ssl->ctx->select) return 0;
    const unsigned char *chosen = NULL;
    unsigned char size = 0;
    int result = ssl->ctx->select(ssl, &chosen, &size, input, (unsigned int)length, ssl->ctx->arg);
    if (result == SSL_TLSEXT_ERR_NOACK) return 0;
    if (result != SSL_TLSEXT_ERR_OK || !chosen || !size) return -1;
    memcpy(output, chosen, size);
    if (ssl->version == TLS1_2_VERSION) {
        memcpy(ssl->selected, chosen, size);
        ssl->selected_size = size;
    }
    return size;
}

static SSL *new_ssl(SSL_CTX *ctx, SSL *stream_parent) {
    if (!ctx) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    SSL *ssl = calloc(1, sizeof(*ssl));
    if (!ssl) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&ssl->refs, 1);
    if (stream_parent) {
        ssl->quic = stream_parent->quic;
        ssl->parent = stream_parent;
        ssl->stream = 1;
        SSL_up_ref(stream_parent);
    } else if (ctx->method->quic) {
        ssl->quic = calloc(1, sizeof(*ssl->quic));
        if (!ssl->quic) {
            free(ssl);
            compat_error(NO_MEMORY);
            return NULL;
        }
    }
    if (ctx->method->dtls) {
        ssl->dtls = calloc(1, sizeof(*ssl->dtls));
        if (!ssl->dtls) {
            free(ssl);
            compat_error(NO_MEMORY);
            return NULL;
        }
    }
    SSL_CTX_up_ref(ctx);
    ssl->ctx = ctx;
    ssl->initial_ctx = ctx;
    ssl->options = ctx->options;
    ssl->key_update = SSL_KEY_UPDATE_NONE;
    ssl->role = ctx->method->role;
    ssl->stream_id = UINT64_MAX;
    ssl->stream_mode = ssl->role == CLIENT ? SSL_DEFAULT_STREAM_MODE_AUTO_BIDI : SSL_DEFAULT_STREAM_MODE_NONE;
    ssl->verify = ctx->verify;
    ssl->param = ctx->param;
    ssl->status_mode = ctx->status_mode;
    ssl->post_handshake_auth = ctx->post_handshake_auth;
    ssl->early_limit = ctx->early_limit;
    ssl->alpn = ctx->alpn;
    return ssl;
}

SSL *SSL_new(SSL_CTX *ctx) { return new_ssl(ctx, NULL); }

int SSL_up_ref(SSL *ssl) {
    if (!ssl) return 0;
    atomic_fetch_add(&ssl->refs, 1);
    return 1;
}

SSL *SSL_new_listener(SSL_CTX *ctx, uint64_t flags) {
    if (!ctx || ctx->method != &quic_server || flags) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl) {
        ssl->listener = 1;
        ssl->blocking = 1;
    }
    return ssl;
}

int SSL_is_listener(SSL *ssl) { return ssl && ssl->listener; }
int SSL_is_connection(SSL *ssl) { return ssl && ssl->quic && !ssl->listener && !ssl->stream; }
SSL *SSL_get0_connection(SSL *ssl) {
    if (ssl && ssl->stream) return ssl->parent;
    return SSL_is_connection(ssl) ? ssl : NULL;
}

SSL *SSL_get0_listener(SSL *ssl) {
    if (SSL_is_listener(ssl)) return ssl;
    SSL *conn = SSL_get0_connection(ssl);
    return conn ? conn->parent : NULL;
}

static int bio_locked(const SSL *ssl) {
    return ssl->tls || ssl->listening || (ssl->quic && ssl->quic->conn);
}

SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl) { return ssl ? ssl->ctx : NULL; }

SSL_CTX *SSL_set_SSL_CTX(SSL *ssl, SSL_CTX *ctx) {
    if (!ssl || ssl->quic || (ctx && ctx->method->quic) || (ssl->tls && !ssl->selecting)) {
        compat_error(BAD_CONFIGURATION);
        return NULL;
    }
    if (!ctx) ctx = ssl->initial_ctx;
    if (ctx->method->dtls != !!ssl->dtls ||
        (ctx->method->role != UNSET && ssl->role != UNSET && ctx->method->role != ssl->role)) {
        compat_error(BAD_CONFIGURATION);
        return NULL;
    }
    if (ctx == ssl->ctx) return ctx;
    // Keep the original context alive for SSL_set_SSL_CTX(ssl, NULL).
    if (ctx != ssl->initial_ctx) SSL_CTX_up_ref(ctx);
    if (ssl->ctx != ssl->initial_ctx) SSL_CTX_free(ssl->ctx);
    ssl->ctx = ctx;
    return ctx;
}

static void release_bios(SSL *ssl) {
    BIO_free(ssl->output);
    BIO_free(ssl->input);
}

static void clear_identity(struct peer_identity *identity) {
    X509_free(identity->leaf);
    sk_X509_pop_free(identity->chain, X509_free);
    sk_X509_pop_free(identity->verified, X509_free);
    *identity = (struct peer_identity){0};
}

void SSL_free(SSL *ssl) {
    if (!ssl || atomic_fetch_sub(&ssl->refs, 1) != 1) return;
    // The listener owns queued connections. Once accepted, the connection
    // retains the listener and removes its own weak list entry on release.
    SSL *parent = ssl->parent;
    if (ssl->listener) {
        while (ssl->connections) {
            SSL *child = ssl->connections;
            ssl->connections = child->next;
            child->parent = NULL;
            SSL_free(child);
        }
    } else if (parent && !ssl->stream) {
        SSL **link = &parent->connections;
        while (*link && *link != ssl) link = &(*link)->next;
        if (*link) *link = ssl->next;
    }
    if (ssl->dtls) dtls_free(ssl->dtls);
    else if (ssl->version == TLS1_2_VERSION) bhash_tls12_free(ssl->tls);
    else if (ssl->tls) bhash_tls13_free(ssl->tls);
    if (ssl->stream && ssl->stream_id != UINT64_MAX && !parent->failed && !parent->sent) {
        bhash_compat_quic_release(ssl->quic->conn, (int64_t)ssl->stream_id);
        SSL_handle_events(parent);
    }
    if (!ssl->stream) quic_free(ssl->quic);
    release_bios(ssl);
    SSL_SESSION_free(ssl->session);
    SSL_SESSION_free(ssl->issued);
    SSL_SESSION_free(ssl->lookup);
    if (ssl->ctx != ssl->initial_ctx) SSL_CTX_free(ssl->ctx);
    SSL_CTX_free(ssl->initial_ctx);
    clear_identity(&ssl->identity);
    clear_identity(&ssl->candidate);
    OPENSSL_free(ssl->response);
    free(ssl->sni);
    free(ssl);
    SSL_free(parent);
}

void SSL_set0_rbio(SSL *ssl, BIO *input) {
    if (!ssl || bio_locked(ssl)) {
        compat_error(BAD_CONFIGURATION);
        return;
    }
    BIO_free(ssl->input);
    ssl->input = input;
    if (ssl->listener && input && input->kind == DGRAM_PAIR_BIO) ssl->blocking = 0;
}

void SSL_set0_wbio(SSL *ssl, BIO *output) {
    if (!ssl || bio_locked(ssl)) {
        compat_error(BAD_CONFIGURATION);
        return;
    }
    BIO_free(ssl->output);
    ssl->output = output;
    if (ssl->listener && output && output->kind == DGRAM_PAIR_BIO) ssl->blocking = 0;
}

void SSL_set_bio(SSL *ssl, BIO *input, BIO *output) {
    if (!ssl || bio_locked(ssl)) {
        compat_error(BAD_CONFIGURATION);
        return;
    }
    if (ssl->input == input && ssl->output == output) return;
    // Each set0 consumes one reference. SSL_set_bio consumes a single reference for a shared BIO.
    if (input && input == output) BIO_up_ref(input);
    if (ssl->input == input) {
        SSL_set0_wbio(ssl, output);
    } else if (ssl->output == output && ssl->input != ssl->output) {
        SSL_set0_rbio(ssl, input);
    } else {
        SSL_set0_rbio(ssl, input);
        SSL_set0_wbio(ssl, output);
    }
}

BIO *SSL_get_rbio(const SSL *ssl) {
    if (ssl && ssl->stream) ssl = ssl->parent;
    return ssl ? ssl->input : NULL;
}
BIO *SSL_get_wbio(const SSL *ssl) {
    if (ssl && ssl->stream) ssl = ssl->parent;
    return ssl ? ssl->output : NULL;
}

int SSL_set_fd(SSL *ssl, int fd) {
    if (!ssl || bio_locked(ssl)) return compat_error(BAD_CONFIGURATION);
    BIO *bio = ssl->quic || ssl->dtls ? BIO_new_dgram(fd, BIO_NOCLOSE) : BIO_new_socket(fd, BIO_NOCLOSE);
    if (!bio) return 0;
    SSL_set_bio(ssl, bio, bio);
    return 1;
}

int SSL_get_fd(const SSL *ssl) { return (int)BIO_get_fd(SSL_get_rbio(ssl), NULL); }

static int set_name(char **slot, const char *name) {
    if (!name || !*name || strlen(name) > 253) return compat_error(BAD_ARGUMENT);
    char *copy = copy_string(name);
    if (!copy) return compat_error(NO_MEMORY);
    free(*slot);
    *slot = copy;
    return 1;
}

X509_VERIFY_PARAM *SSL_get0_param(SSL *ssl) { return ssl ? &ssl->param : NULL; }

int SSL_set_tlsext_host_name(SSL *ssl, const char *name) {
    return ssl && !ssl->tls && !(ssl->quic && ssl->quic->conn) && set_name(&ssl->sni, name);
}

const char *SSL_get_servername(const SSL *ssl, int type) {
    if (!ssl || type != TLSEXT_NAMETYPE_host_name) return NULL;
    if (ssl->role == SERVER) return ssl->server_name[0] ? ssl->server_name : NULL;
    return ssl->sni;
}

int SSL_get_servername_type(const SSL *ssl) {
    return SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) ? TLSEXT_NAMETYPE_host_name : -1;
}

void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *length) {
    *length = ssl ? ssl->selected_size : 0;
    *data = *length ? ssl->selected : NULL;
}

static int fail(SSL *ssl, enum compat_error reason) {
    compat_error(reason);
    ssl->failed = 1;
    ssl->error = SSL_ERROR_SSL;
    return -1;
}

static int retry(SSL *ssl, int64_t result, enum compat_error reason) {
    if (result == BHASH_TLS13_WANT_WRITE) {
        ssl->error = SSL_ERROR_WANT_WRITE;
        BIO_set_retry_write(ssl->output);
    } else if (result == BHASH_TLS13_WANT_READ || result == 0) {
        ssl->error = SSL_ERROR_WANT_READ;
        BIO_set_retry_read(ssl->input);
    } else if (result == BHASH_TLS13_CLOSED) {
        ssl->error = SSL_ERROR_ZERO_RETURN;
        return 0;
    } else return fail(ssl, reason);
    return -1;
}

static int set_revocation(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    X509_STORE *store = &ctx->store;
    unsigned long flags = ssl->param.verify_flags;
    if (flags & X509_V_FLAG_CRL_CHECK) {
        struct crl_sources sources;
        collect_crls(store, &sources);
        if (!bhash_compat_crls(ssl->tls, (uintptr_t)store->file, (uintptr_t)sources.paths, store->file_count,
                               (uintptr_t)sources.lists, store->list_count, !(flags & X509_V_FLAG_CRL_CHECK_ALL))) {
            ssl->verify_error = X509_V_ERR_UNABLE_TO_GET_CRL;
            return compat_error(BAD_REVOCATION);
        }
    }
    if (ctx->offline.count) {
        uintptr_t paths[32];
        for (size_t i = 0; i < ctx->offline.count; i++) paths[i] = (uintptr_t)ctx->offline.paths[i];
        int ok = ssl->role == CLIENT
            ? bhash_tls13_client_set_server_ocsp_files(ssl->tls, (uintptr_t)paths, ctx->offline.count)
            : bhash_tls13_server_set_client_ocsp_files(ssl->tls, (uintptr_t)paths, ctx->offline.count);
        if (!ok) {
            ssl->verify_error = X509_V_ERR_OCSP_VERIFY_FAILED;
            return compat_error(BAD_REVOCATION);
        }
    }
    return 1;
}

int SSL_CTX_set_max_early_data(SSL_CTX *ctx, uint32_t limit) {
    if (!ctx || (ctx->method->quic ? limit && limit != UINT32_MAX : limit > 65536))
        return compat_error(BAD_ARGUMENT);
    ctx->early_limit = limit;
    return 1;
}

uint32_t SSL_CTX_get_max_early_data(const SSL_CTX *ctx) { return ctx ? ctx->early_limit : 0; }

int SSL_set_max_early_data(SSL *ssl, uint32_t limit) {
    if (!ssl || ssl->tls || (ssl->quic && (ssl->quic->conn || ssl->listening)) ||
        (ssl->quic ? limit && limit != UINT32_MAX : limit > 65536)) return compat_error(BAD_ARGUMENT);
    ssl->early_limit = limit;
    ssl->early_limit_set = 1;
    return 1;
}

uint32_t SSL_get_max_early_data(const SSL *ssl) { return ssl ? ssl->early_limit : 0; }

void SSL_CTX_sess_set_new_cb(SSL_CTX *ctx, SSL_new_session_cb cb) { if (ctx) ctx->new_cb = cb; }
void SSL_CTX_sess_set_remove_cb(SSL_CTX *ctx, SSL_remove_session_cb cb) { if (ctx) ctx->remove_cb = cb; }
void SSL_CTX_sess_set_get_cb(SSL_CTX *ctx, SSL_get_session_cb cb) { if (ctx) ctx->get_cb = cb; }
SSL_new_session_cb SSL_CTX_sess_get_new_cb(SSL_CTX *ctx) { return ctx ? ctx->new_cb : NULL; }
SSL_remove_session_cb SSL_CTX_sess_get_remove_cb(SSL_CTX *ctx) { return ctx ? ctx->remove_cb : NULL; }
SSL_get_session_cb SSL_CTX_sess_get_get_cb(SSL_CTX *ctx) { return ctx ? ctx->get_cb : NULL; }

long SSL_CTX_set_session_cache_mode(SSL_CTX *ctx, long mode) {
    if (!ctx) return SSL_SESS_CACHE_OFF;
    long previous = ctx->cache_mode;
    ctx->cache_mode = mode;
    return previous;
}

long SSL_CTX_get_session_cache_mode(const SSL_CTX *ctx) { return ctx ? ctx->cache_mode : SSL_SESS_CACHE_OFF; }

const unsigned char *SSL_SESSION_get_id(const SSL_SESSION *session, unsigned int *length) {
    if (length) *length = session ? session->id_size : 0;
    return session ? session->id : NULL;
}

static void lock_cache(SSL_CTX *ctx) {
    while (atomic_exchange(&ctx->cache_lock, 1)) {}
}

static void unlock_cache(SSL_CTX *ctx) { atomic_store(&ctx->cache_lock, 0); }

long SSL_CTX_sess_number(const SSL_CTX *ctx) { return ctx ? (long)atomic_load(&ctx->cached) : 0; }

// A detached slot owns one reference through the callback. Never run application code under the lock.
static void removed_session(SSL_CTX *ctx, SSL_SESSION *session) {
    if (!session) return;
    if (ctx->remove_cb) ctx->remove_cb(ctx, session);
    SSL_SESSION_free(session);
}

int SSL_CTX_add_session(SSL_CTX *ctx, SSL_SESSION *session) {
    if (!ctx || !session || session->scope != ctx->scope) return 0;
    lock_cache(ctx);
    if (!SSL_SESSION_is_resumable(session)) {
        unlock_cache(ctx);
        return 0;
    }
    unsigned slot = ctx->next_slot;
    for (unsigned i = 0; i < CACHE_CAPACITY; i++) {
        SSL_SESSION *entry = ctx->cache[i];
        if (entry && entry->version == session->version && entry->id_size == session->id_size &&
            !memcmp(entry->id, session->id, session->id_size)) {
            slot = i;
            break;
        }
        if (!entry && ctx->cache[slot]) slot = i;
    }
    SSL_SESSION *old = ctx->cache[slot];
    if (old == session) {
        unlock_cache(ctx);
        return 0;
    }
    if (old) atomic_store(&old->used, 1);
    else atomic_fetch_add(&ctx->cached, 1);
    SSL_SESSION_up_ref(session);
    ctx->cache[slot] = session;
    ctx->next_slot = (slot + 1) % CACHE_CAPACITY;
    unlock_cache(ctx);
    removed_session(ctx, old);
    return 1;
}

enum retirement { ALREADY_USED, EXTERNAL_SESSION, CACHED_SESSION };

static enum retirement retire_session(SSL_CTX *ctx, SSL_SESSION *session) {
    if (!ctx || !session || session->scope != ctx->scope) return ALREADY_USED;
    lock_cache(ctx);
    if (atomic_exchange(&session->used, 1)) {
        unlock_cache(ctx);
        return ALREADY_USED;
    }
    for (unsigned i = 0; i < CACHE_CAPACITY; i++) {
        if (ctx->cache[i] != session) continue;
        ctx->cache[i] = NULL;
        atomic_fetch_sub(&ctx->cached, 1);
        unlock_cache(ctx);
        removed_session(ctx, session);
        return CACHED_SESSION;
    }
    unlock_cache(ctx);
    // An external cache still needs to discard its copy after successful resumption.
    if (ctx->remove_cb) ctx->remove_cb(ctx, session);
    return EXTERNAL_SESSION;
}

int SSL_CTX_remove_session(SSL_CTX *ctx, SSL_SESSION *session) {
    return retire_session(ctx, session) == CACHED_SESSION;
}

void SSL_CTX_flush_sessions_ex(SSL_CTX *ctx, time_t when) {
    if (!ctx || when < 0) return;
    SSL_SESSION *detached[CACHE_CAPACITY];
    unsigned count = 0;
    lock_cache(ctx);
    for (unsigned i = 0; i < CACHE_CAPACITY; i++) {
        SSL_SESSION *entry = ctx->cache[i];
        if (!entry || (when && (uint64_t)when < entry->expires_ms / 1000)) continue;
        ctx->cache[i] = NULL;
        atomic_store(&entry->used, 1);
        detached[count++] = entry;
    }
    atomic_fetch_sub(&ctx->cached, count);
    unlock_cache(ctx);
    for (unsigned i = 0; i < count; i++) removed_session(ctx, detached[i]);
}

void SSL_CTX_flush_sessions(SSL_CTX *ctx, long when) { SSL_CTX_flush_sessions_ex(ctx, (time_t)when); }

int SSL_SESSION_up_ref(SSL_SESSION *session) {
    if (!session) return 0;
    atomic_fetch_add(&session->refs, 1);
    return 1;
}

void SSL_SESSION_free(SSL_SESSION *session) {
    if (!session || atomic_fetch_sub(&session->refs, 1) != 1) return;
    bhash_tls13_session_free(session->ticket);
    X509_free(session->peer);
    free_scope(session->scope);
    compat_clear(session->record, session->record_size);
    free(session);
}

SSL_SESSION *SSL_get_session(const SSL *ssl) { return ssl ? ssl->session : NULL; }

SSL_SESSION *SSL_get1_session(SSL *ssl) {
    SSL_SESSION *session = SSL_get_session(ssl);
    return SSL_SESSION_up_ref(session) ? session : NULL;
}

int SSL_SESSION_is_resumable(const SSL_SESSION *session) {
    if (!session || atomic_load(&session->used)) return 0;
    if (session->ticket) return bhash_compat_session_valid(session->ticket) != 0;
    time_t now = time(NULL);
    return now >= 0 && (uint64_t)now * 1000 < session->expires_ms;
}

int SSL_SESSION_has_ticket(const SSL_SESSION *session) { return session && session->ticket_size != 0; }

void SSL_SESSION_get0_ticket(const SSL_SESSION *session, const unsigned char **ticket, size_t *length) {
    if (ticket) *ticket = session ? session->wire_ticket : NULL;
    if (length) *length = session ? session->ticket_size : 0;
}

unsigned long SSL_SESSION_get_ticket_lifetime_hint(const SSL_SESSION *session) {
    return session ? session->lifetime_hint : 0;
}

uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION *session) {
    return session ? session->early_limit : 0;
}

int SSL_SESSION_get_protocol_version(const SSL_SESSION *session) {
    return session ? session->version : 0;
}

X509 *SSL_SESSION_get0_peer(SSL_SESSION *session) { return session ? session->peer : NULL; }

void SSL_SESSION_get0_alpn_selected(const SSL_SESSION *session, const unsigned char **data, size_t *length) {
    *length = session ? session->selected_size : 0;
    *data = *length ? session->selected : NULL;
}

int SSL_session_reused(const SSL *ssl) { return ssl && ssl->cipher && !ssl->failed && ssl->reused; }

int SSL_get_early_data_status(const SSL *ssl) {
    if (ssl && ssl->stream) ssl = ssl->parent;
    if (!ssl || !ssl->cipher || ssl->failed || ssl->version != TLS1_3_VERSION) return SSL_EARLY_DATA_NOT_SENT;
    bhash_tls13 tls = ssl->quic ? ssl->quic->conn : ssl->tls;
    if (!tls) return SSL_EARLY_DATA_NOT_SENT;
    switch (bhash_tls13_early_status(tls)) {
    case BHASH_TLS13_EARLY_ACCEPTED: return SSL_EARLY_DATA_ACCEPTED;
    case BHASH_TLS13_EARLY_REJECTED: return SSL_EARLY_DATA_REJECTED;
    default: return SSL_EARLY_DATA_NOT_SENT;
    }
}

int SSL_set_session(SSL *ssl, SSL_SESSION *session) {
    if (!ssl || ssl->dtls || ssl->tls || (ssl->quic && ssl->quic->conn) || ssl->role == SERVER ||
        (session && ((!session->ticket && (session->version != TLS1_2_VERSION || !session->peer)) ||
                     session->quic != !!ssl->quic ||
                     session->scope != ssl->ctx->scope || !SSL_SESSION_is_resumable(session))))
        return compat_error(BAD_CONFIGURATION);
    SSL_SESSION_up_ref(session);
    SSL_SESSION_free(ssl->session);
    ssl->session = session;
    return 1;
}

// Only a verified, server-authenticated connection with a supported ticket
// policy can supply a session. Preserve the authenticated identity for PSK use.
static int ticket_policy(const SSL *ssl) {
    const SSL_CTX *ctx = ssl->ctx;
    return !ctx->key &&
        !ssl->status_mode && !ctx->offline.count && !ssl->param.verify_flags &&
        !ssl->verify.callback && !ssl->param.ip_length;
}

static void publish_session(SSL *ssl, SSL_SESSION *session) {
    SSL_CTX *ctx = ssl->initial_ctx;
    SSL_SESSION_free(ssl->session);
    ssl->session = session;
    session->quic = ssl->quic != NULL;
    if (ssl->quic) {
        session->group = (uint16_t)bhash_quic_get_group(ssl->quic->conn);
        bhash_compat_quic_transport(ssl->quic->conn, (uintptr_t)session->transport);
    } else session->group = (uint16_t)bhash_tls13_get_group(ssl->tls);
    session->cipher = ssl->cipher->id;
    session->selected_size = ssl->selected_size;
    memcpy(session->selected, ssl->selected, ssl->selected_size);
    const char *name = ssl->role == SERVER ? ssl->server_name : ssl->sni;
    if (name) memcpy(session->sni, name, strlen(name) + 1);
    session->peer = SSL_get1_peer_certificate(ssl);
    session->param = ssl->param;
    session->verify = ssl->verify;
    long mode = ctx->cache_mode;
    if (!(mode & (ssl->role == CLIENT ? SSL_SESS_CACHE_CLIENT : SSL_SESS_CACHE_SERVER))) return;
    if (!(mode & SSL_SESS_CACHE_NO_AUTO_CLEAR)) SSL_CTX_flush_sessions_ex(ctx, time(NULL));
    // A stateless server ticket needs no per-session cache entry.
    int stateless = ssl->role == SERVER && session->version == TLS1_2_VERSION && session->ticket_size;
    if (stateless && ssl->reused) return;
    if (!stateless && !(mode & SSL_SESS_CACHE_NO_INTERNAL_STORE)) SSL_CTX_add_session(ctx, session);
    if (ctx->new_cb) {
        SSL_SESSION_up_ref(session);
        if (!ctx->new_cb(ssl, session)) SSL_SESSION_free(session);
    }
}

static SSL_SESSION *lookup_session(SSL *ssl, const unsigned char *id) {
    SSL_CTX *ctx = ssl->initial_ctx;
    int version = ssl->quic ? TLS1_3_VERSION : ssl->version;
    SSL_SESSION *session = NULL;
    if ((ctx->cache_mode & SSL_SESS_CACHE_SERVER) && !(ctx->cache_mode & SSL_SESS_CACHE_NO_INTERNAL_LOOKUP)) {
        lock_cache(ctx);
        for (unsigned i = 0; i < CACHE_CAPACITY; ++i) {
            SSL_SESSION *entry = ctx->cache[i];
            if (entry && entry->version == version && entry->record_size &&
                entry->id_size == sizeof(entry->id) && !memcmp(entry->id, id, sizeof(entry->id))) {
                session = entry;
                SSL_SESSION_up_ref(session);
                break;
            }
        }
        unlock_cache(ctx);
        if (session && !SSL_SESSION_is_resumable(session)) {
            SSL_CTX_remove_session(ctx, session);
            SSL_SESSION_free(session);
            session = NULL;
        }
    }
    if (!session && ctx->get_cb) {
        int copy = 1;
        session = ctx->get_cb(ssl, id, SSL_MAX_SSL_SESSION_ID_LENGTH, &copy);
        if (session && copy) SSL_SESSION_up_ref(session);
    }
    if (session && (session->scope != ctx->scope || !session->record_size ||
        session->version != version || session->id_size != sizeof(session->id) ||
        (version == TLS1_2_VERSION && session->ticket_size) ||
        memcmp(session->id, id, sizeof(session->id)) || !SSL_SESSION_is_resumable(session))) {
        SSL_SESSION_free(session);
        return NULL;
    }
    return session;
}

enum session_event {
    CLIENT_TICKET = 1, SERVER_TICKET, LOOKUP_TICKET, CONSUME_TICKET, SESSION12, TICKET12_KEY, TICKET12
};
enum { SESSION12_RECORD_SIZE = 96 };

struct ticket_view {
    uintptr_t data;
    uint64_t size, lifetime;
};
static int same_protocol(const SSL *ssl, const SSL_SESSION *session) {
    return ssl->selected_size == session->selected_size &&
           !memcmp(ssl->selected, session->selected, session->selected_size);
}

struct session_info {
    uintptr_t id;
    uint64_t expires_ms;
    union { uint64_t early_limit, id_size, lifetime; };
    union { uint64_t record_size; uintptr_t ticket_view; };
};

// The native core supplies fresh entropy. One key is shared by all
// connections on the context and replaced when the identity changes.
static int ticket12_key(SSL *ssl, unsigned char *key) {
    SSL_CTX *ctx = ssl->initial_ctx;
    if (ssl->version != TLS1_2_VERSION || ssl->role != SERVER || ssl->ctx != ctx ||
        (ssl->options & SSL_OP_NO_TICKET) || ssl->verify.mode || ssl->status_mode) return 0;
    lock_cache(ctx);
    if (!ctx->ticket12_key_ready || ctx->ticket12_generation != ctx->trust_generation) {
        memcpy(ctx->ticket12_key, key, sizeof(ctx->ticket12_key));
        ctx->ticket12_generation = ctx->trust_generation;
        ctx->ticket12_key_ready = 1;
    }
    memcpy(key, ctx->ticket12_key, sizeof(ctx->ticket12_key));
    unlock_cache(ctx);
    return 1;
}

static int64_t on_session(uintptr_t context, const void *data, int64_t event, const void *metadata) {
    SSL *ssl = (SSL *)context;
    if (event == TICKET12_KEY) return ticket12_key(ssl, (unsigned char *)data);
    if (event == LOOKUP_TICKET) {
        SSL_SESSION_free(ssl->lookup);
        ssl->lookup = lookup_session(ssl, data);
        SSL_SESSION *session = ssl->lookup;
        if (session && ssl->version == TLS1_2_VERSION &&
            (session->peer || ssl->ctx != ssl->initial_ctx || session->trust_generation != ssl->ctx->trust_generation ||
             strcmp(session->sni, ssl->server_name) || !same_protocol(ssl, session))) {
            SSL_SESSION_free(session);
            ssl->lookup = NULL;
        }
        return ssl->lookup ? (int64_t)(uintptr_t)ssl->lookup->record : 0;
    }
    if (event == CONSUME_TICKET) {
        SSL_SESSION *session = ssl->lookup;
        if (!session || data != session->record) return 0;
        return retire_session(ssl->initial_ctx, session) != ALREADY_USED;
    }
    const struct session_info *info = metadata;
    if (event == SESSION12 && (!info->id_size || info->id_size > SSL_MAX_SSL_SESSION_ID_LENGTH)) return 0;
    if (event == SESSION12 && ssl->ctx != ssl->initial_ctx) return 1;
    size_t record_size = event == CLIENT_TICKET ? 0 : info->record_size;
    if (event == TICKET12) {
        if (!record_size || record_size > 16384) return 0;
        record_size += SESSION12_RECORD_SIZE;
    }
    SSL_SESSION *session = calloc(1, sizeof(*session) + record_size);
    if (!session) {
        if (event == CLIENT_TICKET) bhash_tls13_session_free((uintptr_t)data);
        return compat_error(NO_MEMORY);
    }
    atomic_init(&session->refs, 1);
    atomic_init(&session->used, 0);
    session->scope = ssl->initial_ctx->scope;
    atomic_fetch_add(&session->scope->refs, 1);
    session->trust_generation = ssl->initial_ctx->trust_generation;
    session->version = event == SESSION12 || event == TICKET12 ? TLS1_2_VERSION : TLS1_3_VERSION;
    session->id_size = event == SESSION12 ? (unsigned int)info->id_size : sizeof(session->id);
    memcpy(session->id, (const void *)info->id, session->id_size);
    session->expires_ms = info->expires_ms;
    if (session->version == TLS1_3_VERSION) session->early_limit = (uint32_t)info->early_limit;
    session->record_size = record_size;
    if (event == CLIENT_TICKET) {
        const struct ticket_view *view = (const struct ticket_view *)info->ticket_view;
        session->ticket = (uintptr_t)data;
        session->wire_ticket = (const unsigned char *)view->data;
        session->ticket_size = view->size;
        session->lifetime_hint = (unsigned long)view->lifetime;
        if (!ssl->quic) {
            publish_session(ssl, session);
            return 1;
        }
    } else if (event == TICKET12) {
        memcpy(session->record, (const void *)info->id, SESSION12_RECORD_SIZE);
        memcpy(session->record + SESSION12_RECORD_SIZE, data, info->record_size);
        session->wire_ticket = session->record + SESSION12_RECORD_SIZE;
        session->ticket_size = info->record_size;
        session->lifetime_hint = (unsigned long)info->lifetime;
    } else {
        memcpy(session->record, data, record_size);
        if (event == SERVER_TICKET) {
            session->wire_ticket = session->id;
            session->ticket_size = session->id_size;
        }
    }
    // Publish only after the handshake and policy checks are complete.
    SSL_SESSION_free(ssl->issued);
    ssl->issued = session;
    return 1;
}

static int permits_protocol(const SSL *ssl, const SSL_SESSION *session) {
    if (!session->selected_size) return !ssl->alpn.length;
    for (unsigned int pos = 0; pos < ssl->alpn.length;) {
        unsigned int size = ssl->alpn.list[pos++];
        if (size == session->selected_size && !memcmp(ssl->alpn.list + pos, session->selected, size))
            return 1;
        pos += size;
    }
    return 0;
}

static int claim_session(SSL *ssl) {
    SSL_SESSION *session = ssl->session;
    SSL_CTX *ctx = ssl->ctx;
    int allowed_cipher = ssl->version == TLS1_2_VERSION ? (ctx->cipher12 & tls12_mask(session->cipher))
                                                        : (!ctx->cipher || ctx->cipher == session->cipher);
    if (!ticket_policy(ssl) || !ssl->param.host[0] || session->scope != ctx->scope ||
        (!ssl->quic && session->version != ssl->version) || !allowed_cipher ||
        !permits_protocol(ssl, session) ||
        session->trust_generation != ctx->trust_generation ||
        strcmp(session->param.host, ssl->param.host) || session->param.flags != ssl->param.flags ||
        strcmp(session->sni, ssl->sni ? ssl->sni : "") ||
        session->verify.mode != ssl->verify.mode || session->verify.depth != ssl->verify.depth) return 0;
    if (ssl->version == TLS1_2_VERSION) {
        if ((session->ticket_size && (ssl->options & SSL_OP_NO_TICKET)) || !SSL_SESSION_is_resumable(session)) return 0;
        for (int i = 0; i < ctx->group12_count; ++i)
            if (ctx->groups12[i] == session->group) return 1;
        return 0;
    }
    int allowed = !ctx->group_count && session->group == BHASH_TLS13_X25519;
    for (int i = 0; i < ctx->group_count; i++)
        if (ctx->groups[i] == session->group) allowed = 1;
    return allowed && retire_session(ctx, session) != ALREADY_USED;
}

static int resume_client(SSL *ssl) {
    if (!claim_session(ssl)) return 0;
    SSL_SESSION *session = ssl->session;
    ssl->tls = bhash_compat_resume(session->ticket, ssl->input->native, ssl->output->native,
                                   ssl->early_write ? BHASH_TLS13_CLIENT_EARLY_DATA : 0);
    return ssl->tls != 0;
}

static int enable_tickets(SSL *ssl) {
    SSL_CTX *ctx = ssl->initial_ctx;
    if (!ssl->quic && ssl->version == TLS1_2_VERSION) {
        if (ssl->tickets_enabled || (ssl->role == CLIENT && !ticket_policy(ssl)) ||
            (ssl->role == SERVER && (ssl->ctx != ctx || ssl->verify.mode || ssl->status_mode ||
             (!(ctx->cache_mode & SSL_SESS_CACHE_SERVER) && !ctx->get_cb)))) return 1;
        return (int)bhash_compat_enable_tickets(ssl->tls, (uintptr_t)on_session, (uintptr_t)ssl, 0, 0);
    }
    if (ssl->role == CLIENT) {
        if (!ticket_policy(ssl)) return 1;
    } else {
        if (ssl->verify.mode || (!(ctx->cache_mode & SSL_SESS_CACHE_SERVER) && !ctx->get_cb) ||
            (!ssl->quic && !ctx->group_count && !ssl->early_limit && !ctx->new_cb && !ctx->get_cb)) return 1;
    }
    if (ssl->quic) {
        // Only the shared, single-use server cache can authorize early data.
        long mode = ctx->cache_mode;
        int replay_safe = (mode & SSL_SESS_CACHE_SERVER) && !(mode & SSL_SESS_CACHE_NO_INTERNAL);
        uint32_t limit = ssl->role == SERVER && replay_safe ? ssl->early_limit : 0;
        return (int)bhash_compat_enable_tickets(ssl->quic->conn, (uintptr_t)on_session,
                                                (uintptr_t)ssl, limit, limit != 0);
    }
    ssl->tickets_enabled = (int)bhash_compat_enable_tickets(ssl->tls, (uintptr_t)on_session, (uintptr_t)ssl,
                                                           ssl->early_limit, ssl->early_read);
    return ssl->tickets_enabled;
}

static int64_t step(SSL *ssl) {
    if (ssl->negotiate) {
        SSL_CTX *ctx = ssl->initial_ctx;
        int64_t result = bhash_compat_negotiate(ssl->tls, ssl->range_cipher12, (uintptr_t)&ssl->version,
                                                (uintptr_t)ctx->groups12, ctx->group12_count);
        if (result != 1) return result;
        ssl->negotiate = 0;
    }
    if (ssl->version == TLS1_2_VERSION) {
        int64_t result = bhash_tls12_step(ssl->tls);
        if (ssl->lookup && (result == -1 || !bhash_compat_reused(ssl->tls))) {
            SSL_SESSION_free(ssl->lookup);
            ssl->lookup = NULL;
        }
        return result;
    }
    int64_t result = bhash_tls13_step(ssl->tls);
    // A rejected scope or invalid binder must release the lookup without consuming it.
    SSL_SESSION_free(ssl->lookup);
    ssl->lookup = NULL;
    return result;
}

static int64_t verify_peer(uintptr_t context, const void *wire, int64_t length, const void *report);

static int start_dtls(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    X509_VERIFY_PARAM *param = &ssl->param;
    struct dtls_transport *d = ssl->dtls;
    int server = ssl->role == SERVER;
    if (ssl->role == UNSET || (ctx->method->role != UNSET && ctx->method->role != ssl->role) ||
        ssl->session || ssl->early_limit || ssl->post_handshake_auth || ssl->status_mode ||
        ssl->alpn.length || ctx->select || ctx->servername || ctx->offline.count ||
        param->verify_flags || ssl->verify.depth < -1 || (ssl->verify.mode & ~SSL_VERIFY_PEER) ||
        !dtls_bind(d, ssl->input, ssl->output, server)) return 0;
    param->locked = 1;
    ssl->version = DTLS1_2_VERSION;
    if (server) {
        if (!ctx->key || !ctx->count || ssl->verify.mode || param->host[0] || param->ip_length) return 0;
        bhash_tls13_der_certificate chain[32];
        certificate_chain(ctx, chain);
        d->conn = bhash_compat_dtls_start((uintptr_t)chain, ctx->count, (uintptr_t)ctx->key->der,
                                         ctx->key->der_length, 1, ctx->cipher12, d->mtu);
    } else {
        if ((!param->host[0] && !param->ip_length) || (param->flags & ~COMPAT_HOST_FLAGS) ||
            ctx->key || ctx->count) return 0;
        uintptr_t reference[] = {
            (uintptr_t)param->host, strlen(param->host), (uintptr_t)param->ip, param->ip_length,
            param->flags & X509_CHECK_FLAG_NO_WILDCARDS, (uintptr_t)param->peername,
            (uintptr_t)&ssl->verify_error, 0, TLS1_2_VERSION, 0, 0, 0, 0
        };
        uintptr_t presentation[] = {
            ssl->sni ? (uintptr_t)ssl->sni : UINTPTR_MAX, (uintptr_t)ctx->cipher12,
            0, 0, 0, 0, 0
        };
        d->conn = bhash_compat_dtls_start((uintptr_t)ctx->store.file, (uintptr_t)ctx->store.directory,
                                          (uintptr_t)reference, (uintptr_t)presentation, 0, ctx->cipher12, d->mtu);
    }
    ssl->tls = d->conn;
    return d->conn && (server || bhash_compat_verify_chain(ssl->tls, (uintptr_t)ctx->store.file,
        (uintptr_t)ctx->store.directory, 0, (uintptr_t)verify_peer, (uintptr_t)ssl, ssl->verify.depth,
        (uintptr_t)&ssl->verify_error));
}

static int start(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    X509_VERIFY_PARAM *param = &ssl->param;
    param->locked = 1;
    int mode = ssl->verify.mode;
    if (ctx->maximum && ctx->minimum > ctx->maximum) return 0;
    ssl->version = ctx->maximum == TLS1_2_VERSION ? TLS1_2_VERSION : TLS1_3_VERSION;
    int cipher = ssl->version == TLS1_2_VERSION ? ctx->cipher12 : ctx->cipher;
    int allow12 = ctx->group12_count && !(mode & SSL_VERIFY_POST_HANDSHAKE) && !ssl->post_handshake_auth;
    if (ssl->version == TLS1_2_VERSION && !allow12) return 0;
    if (ssl->version == TLS1_3_VERSION && !ctx->group_count && ctx->group12_count == 1) return 0;
    const uint16_t *groups = ssl->version == TLS1_2_VERSION ? ctx->groups12 : ctx->groups;
    int group_count = ssl->version == TLS1_2_VERSION ? ctx->group12_count : ctx->group_count;
    // An explicit TLS 1.2 floor opts the listener into version negotiation.
    // TLS 1.3-only features keep their existing requirements.
    ssl->negotiate = ssl->role == SERVER && !ssl->early_read && allow12 &&
                     ctx->minimum == TLS1_2_VERSION && ssl->version == TLS1_3_VERSION;
    ssl->range_cipher12 = ctx->cipher12;
    int flags = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE;
    if (ssl->version == TLS1_3_VERSION) flags |= SSL_VERIFY_POST_HANDSHAKE;
    if (!ssl->input || !ssl->output || !ssl->input->native || !ssl->output->native ||
        ssl->role == UNSET ||
        (mode & ~flags) || (mode && !(mode & SSL_VERIFY_PEER)) || ssl->verify.depth < -1 ||
        (ctx->method->role != UNSET && ctx->method->role != ssl->role)) return 0;
    if (ssl->session) {
        if (ssl->role != CLIENT) return 0;
        if (ssl->version == TLS1_3_VERSION) return resume_client(ssl);
        if (!claim_session(ssl)) return 0;
        // An abbreviated handshake must use the original session's cipher.
        cipher = tls12_mask(ssl->session->cipher);
    }

    if (ssl->role == CLIENT) {
        if ((!param->host[0] && !param->ip_length) || (param->flags & ~COMPAT_HOST_FLAGS) ||
            (ctx->key != NULL) != (ctx->count != 0)) return 0;
        uintptr_t reference[] = {
            (uintptr_t)param->host, strlen(param->host),
            (uintptr_t)param->ip, param->ip_length,
            param->flags & X509_CHECK_FLAG_NO_WILDCARDS,
            (uintptr_t)param->peername, (uintptr_t)&ssl->verify_error, (uintptr_t)ssl->status_mode,
            (uintptr_t)ssl->version, (uintptr_t)ctx->share_mask,
            (uintptr_t)groups, (uintptr_t)group_count,
            ssl->version == TLS1_3_VERSION && ssl->post_handshake_auth
        };
        uintptr_t presentation[] = {
            ssl->sni ? (uintptr_t)ssl->sni : UINTPTR_MAX,
            (uintptr_t)cipher, 0, ssl->session ? (uintptr_t)ssl->session->record : 0,
            ssl->session ? ssl->session->ticket_size : 0,
            ssl->version == TLS1_2_VERSION && !(ssl->options & SSL_OP_NO_TICKET) &&
                ticket_policy(ssl) && (!ssl->session || ssl->session->ticket_size),
            ssl->session ? ssl->session->expires_ms : 0
        };
        ssl->tls = bhash_compat_client((uintptr_t)ctx->store.file, (uintptr_t)ctx->store.directory,
            (uintptr_t)reference, ssl->input->native, ssl->output->native,
            ssl->alpn.length ? (uintptr_t)ssl->alpn.list : 0, ssl->alpn.length, (uintptr_t)presentation);
        if (ssl->tls && ssl->version == TLS1_2_VERSION && !enable_tickets(ssl)) return 0;
        if (ssl->tls && ctx->key) {
            bhash_tls13_der_certificate chain[32];
            certificate_chain(ctx, chain);
            if (!bhash_tls13_client_set_certificate(ssl->tls, (uintptr_t)chain, ctx->count,
                                                    (uintptr_t)ctx->key->der, ctx->key->der_length)) return 0;
        }
    } else {
        if (param->host[0] || param->ip_length) return 0;
        if (!ctx->servername && (!ctx->key || !ctx->count)) return 0;
        ssl->tls = bhash_compat_server(ssl->input->native, ssl->output->native, cipher,
            (uintptr_t)select_site, (uintptr_t)select_alpn, (uintptr_t)ssl, ssl->version,
            (uintptr_t)groups, group_count, ctx->tuple_ends);
        if (ssl->tls && ssl->version == TLS1_3_VERSION && !enable_tickets(ssl)) return 0;
    }
    if (!ssl->tls) return 0;
    if (ssl->role == SERVER && !(mode & SSL_VERIFY_PEER)) return !ctx->offline.count && !(param->verify_flags & X509_V_FLAG_CRL_CHECK);
    if (ssl->role == SERVER && ssl->version == TLS1_3_VERSION) {
        if (!bhash_tls13_server_enable_post_handshake_auth(ssl->tls)) return 0;
        if (mode & SSL_VERIFY_POST_HANDSHAKE) return set_revocation(ssl);
    }
    if (ssl->role == SERVER) ssl->client_requested = 1;
    if (!bhash_compat_verify_chain(ssl->tls, (uintptr_t)ctx->store.file, (uintptr_t)ctx->store.directory,
        mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT, (uintptr_t)verify_peer, (uintptr_t)ssl, ssl->verify.depth,
        (uintptr_t)&ssl->verify_error)) return 0;
    return set_revocation(ssl);
}

// The core has validated the complete Certificate list. Expose a private
// copy of its first status_request payload for the OpenSSL leaf accessor.
static int save_status(SSL *ssl, const unsigned char *extensions, size_t available) {
    if (available < 2) return 0;
    size_t length = (size_t)extensions[0] << 8 | extensions[1];
    if (length > available - 2) return 0;
    if (length) {
        if (length <= 8) return 0;
        ssl->response_length = (int)length - 8;
        ssl->response = OPENSSL_malloc((size_t)ssl->response_length);
        if (!ssl->response) return 0;
        memcpy(ssl->response, extensions + 10, (size_t)ssl->response_length);
    }
    return 1;
}

static int receive_status(SSL *ssl) {
    if (ssl->ctx->status_cb) {
        ssl->status_active = 1;
        int ok = ssl->ctx->status_cb(ssl, ssl->ctx->status_arg);
        ssl->status_active = 0;
        if (ok <= 0) {
            ssl->verify_error = X509_V_ERR_APPLICATION_VERIFICATION;
            return 0;
        }
    }
    return 1;
}

// CertificateEntry records carry a three-byte DER length and a two-byte
// extension length. The TLS 1.2 reader supplies empty extensions.
static int decode_peer(SSL *ssl, struct peer_identity *identity, const unsigned char *wire, size_t length) {
    identity->chain = sk_X509_new_null();
    if (!identity->chain) return 0;
    while (length) {
        if (length < 5 || sk_X509_num(identity->chain) >= 32) return 0;
        size_t size = (size_t)wire[0] << 16 | (size_t)wire[1] << 8 | wire[2];
        if (!size || size > length - 5) return 0;
        const unsigned char *cursor = wire + 3;
        X509 *cert = d2i_X509(NULL, &cursor, (long)size);
        if (!cert || cursor != wire + 3 + size) {
            X509_free(cert);
            return 0;
        }
        length -= size + 3;
        size_t extensions = (size_t)cursor[0] << 8 | cursor[1];
        if (extensions > length - 2) {
            X509_free(cert);
            return 0;
        }
        if (!identity->leaf) {
            identity->leaf = cert;
            if (ssl->role == CLIENT && ssl->status_mode && !save_status(ssl, cursor, length)) return 0;
            if (ssl->role == CLIENT) X509_up_ref(cert);
        }
        if (ssl->role == CLIENT || cert != identity->leaf) {
            if (!sk_X509_push(identity->chain, cert)) {
                X509_free(cert);
                return 0;
            }
        }
        wire = cursor + extensions + 2;
        length -= extensions + 2;
    }
    return identity->leaf != NULL;
}

static int64_t verify_peer(uintptr_t context, const void *wire, int64_t length, const void *report) {
    SSL *ssl = (SSL *)context;
    struct peer_identity *identity = ssl->post_auth == PHA_WAITING ? &ssl->candidate : &ssl->identity;
    if (!wire || length <= 0 || length > 32768 || identity->chain ||
        !decode_peer(ssl, identity, wire, (size_t)length)) return 0;
    X509_STORE_CTX ctx = {
        .store = &ssl->initial_ctx->store, .ssl = ssl, .cert = identity->leaf,
        .untrusted = identity->chain, .param = ssl->param, .callback = ssl->verify.callback,
        .error = ssl->verify_error ? (int)ssl->verify_error : X509_V_ERR_UNSPECIFIED
    };
    // The verifier sees the complete input list even on a server, where
    // SSL_get_peer_cert_chain omits the leaf.
    if (ssl->role == SERVER && ctx.callback) {
        ctx.untrusted = sk_X509_new_null();
        if (!sk_X509_push(ctx.untrusted, identity->leaf)) {
            sk_X509_free(ctx.untrusted);
            return 0;
        }
        for (int i = 0; i < sk_X509_num(identity->chain); ++i) {
            if (!sk_X509_push(ctx.untrusted, sk_X509_value(identity->chain, i))) {
                sk_X509_free(ctx.untrusted);
                return 0;
            }
        }
    }
    ssl->verifying = 1;
    int accepted = verify_path(&ctx, report);
    ssl->verifying = 0;
    if (ctx.untrusted != identity->chain) sk_X509_free(ctx.untrusted);
    ssl->verify_error = (uint64_t)ctx.error;
    if (!accepted) {
        sk_X509_pop_free(ctx.chain, X509_free);
        return 0;
    }
    identity->verified = ctx.chain;
    return 1;
}

static int read_protocol(SSL *ssl) {
    int64_t length = bhash_tls13_get_alpn(ssl->tls, (uintptr_t)ssl->selected, sizeof(ssl->selected));
    if (length < 0) return 0;
    ssl->selected_size = (unsigned int)length;
    return 1;
}

static int finish(SSL *ssl) {
    uint64_t info[3];
    if (!bhash_compat_tls_info(ssl->tls, (uintptr_t)info)) return 0;
    if (ssl->version == TLS1_2_VERSION) info[0] = (uint64_t)bhash_tls12_get_cipher(ssl->tls);
    if (ssl->dtls) info[0] = (uint64_t)bhash_dtls12_status(ssl->tls);
    else if (!read_protocol(ssl)) return 0;
    if (ssl->version == TLS1_2_VERSION) {
        ssl->reused = bhash_compat_reused(ssl->tls) != 0;
        if (ssl->reused) {
            if (ssl->role == SERVER) {
                // Stateless tickets have no cache lookup. Their authenticated
                // snapshot is published below once the connection is ready.
                if (ssl->lookup) {
                    ssl->session = ssl->lookup;
                    ssl->lookup = NULL;
                } else if (!ssl->issued || !ssl->issued->ticket_size) return 0;
            } else if (!ssl->session || !same_protocol(ssl, ssl->session)) return 0;
        } else {
            // A cache miss is a full, independently verified handshake.
            SSL_SESSION_free(ssl->session);
            ssl->session = NULL;
        }
    }
    if (ssl->identity.leaf) {
        if (ssl->role == CLIENT && ssl->status_mode && !receive_status(ssl)) return 0;
    } else if (ssl->role == CLIENT && ssl->session) {
        if (!X509_up_ref(ssl->session->peer)) return 0;
        ssl->identity.leaf = ssl->session->peer;
        memcpy(ssl->param.peername, ssl->session->param.peername, sizeof(ssl->param.peername));
    } else if (ssl->role == CLIENT || (ssl->client_requested && (ssl->verify.mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT))) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        if (info[0] == (uint64_t)suites[i].id) {
            ssl->cipher = &suites[i];
            if (ssl->version == TLS1_3_VERSION)
                ssl->reused = ssl->role == CLIENT ? ssl->session != NULL : bhash_compat_reused(ssl->tls) != 0;
            ssl->param.authenticated = 1;
            if (ssl->role == CLIENT && ssl->version == TLS1_3_VERSION && !enable_tickets(ssl)) return 0;
            if (ssl->issued) {
                SSL_SESSION *session = ssl->issued;
                ssl->issued = NULL;
                publish_session(ssl, session);
            }
            return 1;
        }
    }
    return 0;
}

void SSL_set_connect_state(SSL *ssl) { if (ssl && !ssl->tls) ssl->role = CLIENT; }
void SSL_set_accept_state(SSL *ssl) { if (ssl && !ssl->tls && !ssl->quic) ssl->role = SERVER; }
int SSL_is_init_finished(const SSL *ssl) {
    return ssl && ssl->cipher && !ssl->failed && ssl->key_update == SSL_KEY_UPDATE_NONE &&
           ssl->post_auth != PHA_SCHEDULED && ssl->post_auth != PHA_QUEUED;
}

int SSL_verify_client_post_handshake(SSL *ssl) {
    if (!SSL_is_init_finished(ssl) || ssl->version != TLS1_3_VERSION || ssl->role != SERVER ||
        !(ssl->verify.mode & SSL_VERIFY_PEER) || ssl->post_auth != PHA_IDLE || ssl->verifying ||
        ssl->write_data || SSL_get_shutdown(ssl) ||
        (ssl->client_requested && (ssl->verify.mode & SSL_VERIFY_CLIENT_ONCE)))
        return compat_error(BAD_CONFIGURATION);
    int64_t status = bhash_tls13_server_post_handshake_auth_status(ssl->tls);
    if (status != BHASH_TLS13_POST_HANDSHAKE_AUTH_READY &&
        status != BHASH_TLS13_POST_HANDSHAKE_AUTH_AUTHENTICATED) return compat_error(BAD_CONFIGURATION);
    ssl->post_auth = PHA_SCHEDULED;
    return 1;
}

static int send_client_request(SSL *ssl) {
    if (ssl->post_auth == PHA_SCHEDULED) {
        X509_STORE *store = &ssl->initial_ctx->store;
        int64_t status = bhash_compat_request_client(ssl->tls, (uintptr_t)store->file,
            (uintptr_t)store->directory, ssl->verify.mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
            (uintptr_t)verify_peer, (uintptr_t)ssl, ssl->verify.depth, (uintptr_t)&ssl->verify_error);
        if (!status) return fail(ssl, BAD_CONFIGURATION);
        if (status != 1) return retry(ssl, status, BAD_RECORD);
        ssl->post_auth = PHA_QUEUED;
    }
    int64_t status = bhash_bio_flush(ssl->output->native);
    if (status != 1) return retry(ssl, status, BAD_RECORD);
    ssl->post_auth = PHA_WAITING;
    ssl->client_requested = 1;
    return 1;
}

static int finish_client_request(SSL *ssl) {
    int64_t status = bhash_tls13_server_post_handshake_auth_status(ssl->tls);
    if (status == BHASH_TLS13_POST_HANDSHAKE_AUTH_PENDING) return 1;
    if (status == BHASH_TLS13_POST_HANDSHAKE_AUTH_AUTHENTICATED && ssl->candidate.leaf) {
        // A verified chain is provisional until CertificateVerify and Finished both pass.
        clear_identity(&ssl->identity);
        ssl->identity = ssl->candidate;
        ssl->candidate = (struct peer_identity){0};
    } else if (status != BHASH_TLS13_POST_HANDSHAKE_AUTH_READY || ssl->candidate.leaf) {
        clear_identity(&ssl->candidate);
        return 0;
    }
    ssl->post_auth = PHA_IDLE;
    return 1;
}

int SSL_get_key_update_type(const SSL *ssl) {
    return ssl ? ssl->key_update : SSL_KEY_UPDATE_NONE;
}

int SSL_key_update(SSL *ssl, int updatetype) {
    if (!SSL_is_init_finished(ssl) || ssl->version != TLS1_3_VERSION ||
        ssl->write_data || SSL_get_shutdown(ssl)) return compat_error(BAD_CONFIGURATION);
    if (updatetype != SSL_KEY_UPDATE_NOT_REQUESTED && updatetype != SSL_KEY_UPDATE_REQUESTED)
        return compat_error(BAD_ARGUMENT);
    if (ssl->quic) {
        if (!SSL_is_connection(ssl) || !bhash_quic_key_update(ssl->quic->conn))
            return compat_error(BAD_CONFIGURATION);
        return SSL_handle_events(ssl);
    }
    ssl->key_update = updatetype;
    return 1;
}

static int send_key_update(SSL *ssl) {
    if (!ssl->update_queued) {
        int64_t status = bhash_compat_key_update(ssl->tls, ssl->key_update);
        if (status != 1) return retry(ssl, status, BAD_RECORD);
        ssl->update_queued = 1;
    }
    // A blocked transport has already advanced its sending key. Retry only the flush.
    int64_t status = bhash_bio_flush(ssl->output->native);
    if (status != 1) return retry(ssl, status, BAD_RECORD);
    ssl->update_queued = 0;
    ssl->key_update = SSL_KEY_UPDATE_NONE;
    return 1;
}

static int export_material(SSL *ssl, unsigned char *out, size_t olen, const char *label,
                           size_t llen, const unsigned char *context, size_t contextlen, int early) {
    if (!ssl || !ssl->tls || ssl->failed || ssl->version != TLS1_3_VERSION) return 0;
    if (early ? (!ssl->early_sent && !ssl->early_read) : !ssl->cipher) return 0;
    if (!out || !olen || olen > 255 * 48 || !label || !llen || llen > 249 ||
        contextlen > INT_MAX || (contextlen && !context)) return compat_error(BAD_ARGUMENT);
    return (int)bhash_compat_export(ssl->tls, (uintptr_t)out, (int64_t)olen, (uintptr_t)label,
                                     (int64_t)llen, (uintptr_t)context, (int64_t)contextlen, early);
}

int SSL_export_keying_material(SSL *ssl, unsigned char *out, size_t olen, const char *label,
                               size_t llen, const unsigned char *context, size_t contextlen, int use_context) {
    return export_material(ssl, out, olen, label, llen, use_context ? context : NULL,
                           use_context ? contextlen : 0, 0);
}

int SSL_export_keying_material_early(SSL *ssl, unsigned char *out, size_t olen, const char *label,
                                     size_t llen, const unsigned char *context, size_t contextlen) {
    return export_material(ssl, out, olen, label, llen, context, contextlen, 1);
}

static int start_quic_client(SSL *ssl);
static int quic_write_early(SSL *ssl, const void *buf, size_t length, size_t *written);
static int quic_read_early(SSL *ssl, void *buf, size_t length, size_t *readbytes);

int SSL_write_early_data(SSL *ssl, const void *buf, size_t length, size_t *written) {
    if (written) *written = 0;
    if (!ssl || ssl->failed) return 0;
    if (ssl->quic) return quic_write_early(ssl, buf, length, written);
    SSL_set_connect_state(ssl);
    if (!written || !buf || !length || ssl->role != CLIENT || !ssl->session ||
        ssl->cipher || (ssl->tls && !ssl->early_write) ||
        (ssl->write_data && (buf != ssl->write_data || length != (size_t)ssl->write_size)) ||
        length > ssl->session->early_limit - ssl->early_sent) {
        fail(ssl, BAD_ARGUMENT);
        return 0;
    }
    ssl->error = SSL_ERROR_NONE;
    ssl->early_write = 1;
    if (!ssl->tls && !start(ssl)) {
        fail(ssl, BAD_CONFIGURATION);
        return 0;
    }
    ssl->write_data = buf;
    ssl->write_size = (int)length;
    while (ssl->written < ssl->write_size) {
        int64_t n = bhash_tls13_write_early(ssl->tls, (uintptr_t)(ssl->write_data + ssl->written),
                                            ssl->write_size - ssl->written);
        if (n <= 0) {
            retry(ssl, n, BAD_RECORD);
            return 0;
        }
        ssl->written += (int)n;
    }
    int64_t result = bhash_bio_flush(ssl->output->native);
    if (result != 1) {
        retry(ssl, result, BAD_RECORD);
        return 0;
    }
    ssl->early_sent += (uint32_t)length;
    ssl->write_data = NULL;
    ssl->written = 0;
    *written = length;
    return 1;
}

int SSL_read_early_data(SSL *ssl, void *buf, size_t length, size_t *readbytes) {
    if (readbytes) *readbytes = 0;
    if (!ssl || ssl->failed) return SSL_READ_EARLY_DATA_ERROR;
    if (ssl->quic) return quic_read_early(ssl, buf, length, readbytes);
    SSL_set_accept_state(ssl);
    if (!buf || !length || !readbytes || ssl->role != SERVER || ssl->early_finished ||
        (ssl->tls && !ssl->early_read) || ssl->selecting || ssl->status_active || ssl->verifying) {
        fail(ssl, BAD_ARGUMENT);
        return SSL_READ_EARLY_DATA_ERROR;
    }
    ssl->error = SSL_ERROR_NONE;
    ssl->early_read = 1;
    if ((!ssl->tls && !start(ssl)) || ssl->version != TLS1_3_VERSION) {
        fail(ssl, BAD_CONFIGURATION);
        return SSL_READ_EARLY_DATA_ERROR;
    }
    int count = length > INT_MAX ? INT_MAX : (int)length;
    int64_t n = bhash_tls13_read_early(ssl->tls, (uintptr_t)buf, count);
    if (!n && bhash_compat_early_pending(ssl->tls)) {
        int64_t result = step(ssl);
        if (result == 1 && !finish(ssl)) {
            fail(ssl, BAD_HANDSHAKE);
            return SSL_READ_EARLY_DATA_ERROR;
        }
        if (result < 0 && result != BHASH_TLS13_WANT_READ && result != BHASH_TLS13_WANT_WRITE) {
            retry(ssl, result, BAD_HANDSHAKE);
            return SSL_READ_EARLY_DATA_ERROR;
        }
        n = bhash_tls13_read_early(ssl->tls, (uintptr_t)buf, count);
        if (!n && bhash_compat_early_pending(ssl->tls)) {
            retry(ssl, result, BAD_HANDSHAKE);
            return SSL_READ_EARLY_DATA_ERROR;
        }
    }
    if (n < 0) {
        retry(ssl, n, BAD_RECORD);
        return SSL_READ_EARLY_DATA_ERROR;
    }
    if (n) {
        if (!read_protocol(ssl)) {
            fail(ssl, BAD_HANDSHAKE);
            return SSL_READ_EARLY_DATA_ERROR;
        }
        *readbytes = (size_t)n;
        return SSL_READ_EARLY_DATA_SUCCESS;
    }
    ssl->early_finished = 1;
    return SSL_READ_EARLY_DATA_FINISH;
}

int SSL_is_quic(const SSL *ssl) { return ssl && ssl->quic; }
int SSL_is_dtls(const SSL *ssl) { return ssl && ssl->dtls; }

long SSL_set_mtu(SSL *ssl, long mtu) {
    if (!SSL_is_dtls(ssl) || ssl->tls || mtu < 256 || mtu > 1200) return 0;
    ssl->dtls->mtu = (unsigned int)mtu;
    return mtu;
}

size_t DTLS_get_data_mtu(const SSL *ssl) {
    return SSL_is_dtls(ssl) && SSL_is_init_finished(ssl) ? ssl->dtls->mtu - 37 : 0;
}

int SSL_set1_initial_peer_addr(SSL *ssl, const BIO_ADDR *addr) {
    if (!SSL_is_quic(ssl) || ssl->role != CLIENT || ssl->quic->conn || !datagram_ip(addr) || !BIO_ADDR_rawport(addr))
        return compat_error(BAD_ARGUMENT);
    BIO_ADDR *copy = BIO_ADDR_dup(addr);
    if (!copy) return 0;
    BIO_ADDR_free(ssl->quic->peer);
    ssl->quic->peer = copy;
    return 1;
}

int SSL_bhash_quic_probe(SSL *ssl, int fd, const BIO_ADDR *peer) {
    if (!SSL_is_connection(ssl) || !ssl->cipher || ssl->failed || ssl->sent || fd < 0 ||
        !ssl->input || ssl->input->kind != DGRAM_BIO || ssl->input != ssl->output)
        return compat_error(BAD_CONFIGURATION);
    struct quic_transport *q = ssl->quic;
    if (q->candidate || q->pending) return 0;
    if (!peer) peer = q->peer;
    if (!datagram_ip(peer) || !BIO_ADDR_rawport(peer)) return compat_error(BAD_ARGUMENT);
    if (fd == SSL_get_fd(ssl)) {
        if (!datagram_address_equal(peer, q->peer) || !bhash_quic_probe(q->conn, q->active_path)) return 0;
        return SSL_handle_events(ssl);
    }
    if (ssl->role != CLIENT) return compat_error(BAD_CONFIGURATION);
    BIO *socket = BIO_new_dgram(fd, BIO_NOCLOSE);
    BIO_ADDR *address = BIO_ADDR_dup(peer);
    if (!socket || !address || !datagram_prepare(socket) || socket->connected ||
        !bhash_quic_probe(q->conn, q->next_path + 1)) {
        BIO_free(socket);
        BIO_ADDR_free(address);
        return 0;
    }
    q->candidate_bio = socket;
    q->candidate = address;
    q->candidate_path = ++q->next_path;
    return SSL_handle_events(ssl);
}

int SSL_bhash_quic_migrate(SSL *ssl) {
    if (!SSL_is_connection(ssl) || ssl->role != CLIENT || ssl->failed || ssl->sent) return 0;
    struct quic_transport *q = ssl->quic;
    if (!q->candidate_bio || q->pending || !bhash_quic_migrate(q->conn, q->candidate_path)) return 0;
    release_bios(ssl);
    ssl->input = ssl->output = q->candidate_bio;
    BIO_up_ref(ssl->input);
    q->candidate_bio = NULL;
    quic_promote_candidate(q);
    return SSL_handle_events(ssl);
}

int SSL_bhash_quic_path_status(const SSL *ssl) {
    if (!ssl || !ssl->quic || ssl->failed || !ssl->cipher) return BHASH_QUIC_PATH_UNKNOWN;
    const struct quic_transport *q = ssl->quic;
    return (int)bhash_quic_path_status(q->conn, q->candidate ? q->candidate_path : q->active_path);
}

int SSL_bhash_quic_get_peer_addr(const SSL *ssl, BIO_ADDR *peer) {
    return ssl && ssl->quic && ssl->quic->peer && peer && BIO_ADDR_copy(peer, ssl->quic->peer);
}

static int quic_ready(SSL *ssl) {
    bhash_quic conn = ssl->quic->conn;
    if (!ssl->cipher && bhash_quic_status(conn) == 1) {
        int64_t size = bhash_tls13_get_alpn(conn, (uintptr_t)ssl->selected, sizeof(ssl->selected));
        if (size <= 0) return 0;
        ssl->selected_size = (unsigned int)size;
        ssl->version = TLS1_3_VERSION;
        int64_t cipher = bhash_compat_quic_cipher(conn);
        for (size_t i = 0; i < 3; i++) {
            if (suites[i].id == cipher) ssl->cipher = &suites[i];
        }
        if (!ssl->cipher) return 0;
        ssl->reused = bhash_compat_reused(conn) != 0;
        if (ssl->role == CLIENT && ssl->session) {
            uint64_t limits[8];
            if (!bhash_compat_quic_transport(conn, (uintptr_t)limits) ||
                memcmp(limits, ssl->session->transport, sizeof(limits))) return 0;
        }
        ssl->param.authenticated = 1;
    }
    if (ssl->cipher && ssl->issued) {
        SSL_SESSION *ticket = ssl->issued;
        ssl->issued = NULL;
        publish_session(ssl, ticket);
    }
    return 1;
}

static struct quic_options quic_options(const SSL_CTX *ctx) {
    int mask = ctx->method->role == SERVER ? ctx->tuple_ends : ctx->share_mask;
    return (struct quic_options){(uintptr_t)ctx->groups, ctx->group_count, mask, ctx->cipher};
}

int SSL_listen(SSL *ssl) {
    if (!SSL_is_listener(ssl) || ssl->failed) return compat_error(BAD_CONFIGURATION);
    if (ssl->listening) return 1;
    SSL_CTX *ctx = ssl->ctx;
    if (ctx->maximum == TLS1_2_VERSION || ssl->verify.mode || ctx->servername ||
        ctx->staples.count || ctx->offline.count || ctx->status_cb ||
        (!ctx->select && !ssl->alpn.length) || !SSL_CTX_check_private_key(ctx) ||
        !ssl->input || !ssl->output || ssl->input->kind != DGRAM_BIO || ssl->output->kind != DGRAM_BIO ||
        ssl->input->connected || ssl->output->connected || !datagram_prepare(ssl->input) ||
        (ssl->output != ssl->input && !datagram_prepare(ssl->output)))
        return compat_error(BAD_CONFIGURATION);
    ssl->quic->source = BIO_ADDR_new();
    if (!ssl->quic->source) return 0;
    ssl->listening = 1;
    return 1;
}

static SSL *new_peer(SSL *listener, const unsigned char *id, size_t length) {
    SSL_CTX *ctx = listener->ctx;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return NULL;
    struct quic_transport *q = ssl->quic;
    q->peer = BIO_ADDR_dup(listener->quic->source);
    memcpy(q->initial_id, id, length);
    q->initial_size = length;
    ssl->alpn = listener->alpn;
    if (listener->early_limit_set) ssl->early_limit = listener->early_limit;
    ssl->blocking = listener->blocking;
    ssl->input = listener->input;
    ssl->output = listener->output;
    BIO_up_ref(ssl->input);
    BIO_up_ref(ssl->output);
    bhash_tls13_der_certificate chain[32];
    certificate_chain(ctx, chain);
    if (q->peer) {
        struct quic_options options = quic_options(ctx);
        q->conn = bhash_compat_quic_server_list((uintptr_t)chain, ctx->count, (uintptr_t)ctx->key->der,
            ctx->key->der_length, ssl->alpn.length ? (uintptr_t)ssl->alpn.list : 0, ssl->alpn.length,
            (uintptr_t)&options, ctx->select ? (uintptr_t)select_alpn : 0, (uintptr_t)ssl);
    }
    if (!q->conn || !enable_tickets(ssl) || bhash_compat_quic_timer(q->conn, (uintptr_t)&q->last) < 0) {
        SSL_free(ssl);
        return NULL;
    }
    ssl->parent = listener;
    return ssl;
}

static int peer_packet(SSL *listener, const unsigned char *packet, size_t length) {
    // QUIC v1 uses a length-prefixed destination ID in long headers.
    // Short headers carry the server's fixed eight-byte ID.
    if (length < 21 || length > 2048 || !(packet[0] & 0x40)) return 1;
    int long_header = packet[0] & 0x80;
    int initial = long_header && !(packet[0] & 0x30);
    const unsigned char *id = packet + (long_header ? 6 : 1);
    size_t size = long_header ? packet[5] : 8;
    if (size > 20 || size > length - (long_header ? 6u : 1u) ||
        (long_header && memcmp(packet + 1, "\0\0\0\1", 4))) return 1;
    SSL **link = &listener->connections;
    unsigned count = 0;
    for (; *link; link = &(*link)->next) {
        struct quic_transport *q = (*link)->quic;
        count++;
        if (!long_header && bhash_compat_quic_match_id(q->conn, (uintptr_t)id)) break;
        if (!datagram_address_equal(q->peer, listener->quic->source)) continue;
        if (long_header && size == 8 && bhash_compat_quic_match_id(q->conn, (uintptr_t)id)) break;
        if (long_header && !(packet[0] & 0x20) && size == q->initial_size &&
            !memcmp(id, q->initial_id, size)) break;
    }
    int fresh = !*link;
    if (fresh) {
        if (!initial || length < 1200 || size < 8 || count >= 32) return 1;
        *link = new_peer(listener, id, size);
        if (!*link) return 0;
    }
    SSL *ssl = *link;
    if (ssl->failed || ssl->sent) return 1;
    int result = quic_receive(ssl->quic, ssl->output, packet, length, listener->quic->source);
    if (result > 0 && quic_ready(ssl)) return 1;
    if (!result && !fresh) return 1;
    if (ssl->accepted) {
        ssl->failed = 1;
        ssl->error = SSL_ERROR_SSL;
    } else {
        *link = ssl->next;
        ssl->parent = NULL;
        SSL_free(ssl);
    }
    return 1;
}

static int listener_events(SSL *listener) {
    if (!listener->listening) return 1;
    if (listener->pumping) return 0;
    listener->pumping = 1;
    SSL **link = &listener->connections;
    while (*link) {
        SSL *ssl = *link;
        if (!ssl->failed && !quic_tick(ssl->quic, ssl->output)) {
            ssl->failed = 1;
            ssl->error = SSL_ERROR_SSL;
        }
        if (!ssl->accepted && (ssl->failed || bhash_quic_status(ssl->quic->conn) == 2)) {
            *link = ssl->next;
            ssl->parent = NULL;
            SSL_free(ssl);
        } else link = &ssl->next;
    }
    int ok = 1;
    for (int i = 0; i < 32; i++) {
        unsigned char packet[2049];
        BIO_MSG msg = {.data = packet, .data_len = sizeof(packet), .peer = listener->quic->source};
        size_t count;
        ok = BIO_recvmmsg(listener->input, &msg, sizeof(msg), 1, 0, &count);
        if (!ok || !count) break;
        if (!peer_packet(listener, packet, msg.data_len)) {
            ok = 0;
            break;
        }
    }
    listener->pumping = 0;
    return ok;
}

static int queued(const SSL *ssl) {
    return !ssl->accepted && !ssl->failed &&
        ((ssl->cipher && bhash_quic_status(ssl->quic->conn) == 1) || bhash_compat_quic_early(ssl->quic->conn));
}

size_t SSL_get_accept_connection_queue_len(SSL *ssl) {
    size_t count = 0;
    if (SSL_is_listener(ssl))
        for (SSL *peer = ssl->connections; peer; peer = peer->next) count += queued(peer);
    return count;
}

SSL *SSL_accept_connection(SSL *ssl, uint64_t flags) {
    if ((flags & ~SSL_ACCEPT_CONNECTION_NO_BLOCK) || !SSL_listen(ssl)) return NULL;
    for (;;) {
        if (!SSL_handle_events(ssl)) return NULL;
        for (SSL *peer = ssl->connections; peer; peer = peer->next) {
            if (!queued(peer)) continue;
            peer->accepted = 1;
            SSL_up_ref(ssl);
            ssl->error = SSL_ERROR_NONE;
            return peer;
        }
        if (!ssl->blocking || (flags & SSL_ACCEPT_CONNECTION_NO_BLOCK)) {
            ssl->error = SSL_ERROR_WANT_READ;
            return NULL;
        }
        if (!quic_wait(ssl, ssl->quic)) {
            fail(ssl, BAD_BIO);
            return NULL;
        }
    }
}

int SSL_set_blocking_mode(SSL *ssl, int blocking) {
    if ((!SSL_is_quic(ssl) && !SSL_is_dtls(ssl)) || (blocking && (!ssl->input || !ssl->output ||
        ssl->input->kind != DGRAM_BIO || ssl->output->kind != DGRAM_BIO))) return 0;
    ssl->blocking = blocking != 0;
    return 1;
}

int SSL_get_blocking_mode(SSL *ssl) { return SSL_is_quic(ssl) || SSL_is_dtls(ssl) ? ssl->blocking : -1; }

int SSL_net_read_desired(SSL *ssl) {
    if (SSL_is_dtls(ssl)) return !ssl->failed && ssl->tls && !ssl->dtls->pending && !ssl->dtls->received;
    if (!SSL_is_quic(ssl) || ssl->failed) return 0;
    if (ssl->listener) return ssl->listening;
    SSL *conn = SSL_get0_connection(ssl);
    return conn->quic->conn && !conn->sent && !conn->failed && !conn->quic->pending;
}

int SSL_net_write_desired(SSL *ssl) {
    if (SSL_is_dtls(ssl)) return !ssl->failed && ssl->dtls->pending != 0;
    if (!SSL_is_quic(ssl) || ssl->failed) return 0;
    SSL *listener = SSL_get0_listener(ssl);
    if (!listener) return ssl->quic->pending != 0;
    for (SSL *peer = listener->connections; peer; peer = peer->next)
        if (!peer->failed && peer->quic->pending) return 1;
    return 0;
}

int SSL_get_event_timeout(SSL *ssl, struct timeval *tv, int *infinite) {
    if (!ssl || ssl->failed) return 0;
    if (ssl->dtls) return quic_timeout(dtls_delay(ssl->dtls), tv, infinite);
    // A child shares the listener's receive queue. An event loop waiting
    // on it must also wake when another peer needs to send a paced flight.
    SSL *listener = SSL_get0_listener(ssl);
    if (listener) ssl = listener;
    int64_t delay = quic_delay(ssl->quic);
    if (ssl->listener) {
        for (SSL *peer = ssl->connections; peer; peer = peer->next) {
            if (peer->failed) continue;
            int64_t next = quic_delay(peer->quic);
            if (next >= 0 && next < delay) delay = next;
        }
    }
    return quic_timeout(delay, tv, infinite);
}

int DTLSv1_get_timeout(SSL *ssl, struct timeval *tv) {
    int infinite;
    return SSL_is_dtls(ssl) && SSL_get_event_timeout(ssl, tv, &infinite) && !infinite;
}

int DTLSv1_handle_timeout(SSL *ssl) {
    if (!SSL_is_dtls(ssl)) return 0;
    if (ssl->failed) return -1;
    if (!ssl->tls) return 0;
    int result = dtls_tick(ssl->dtls, ssl->output);
    return result < 0 ? fail(ssl, BAD_HANDSHAKE) : result;
}

static int pump_dtls(SSL *ssl) {
    if (!ssl->tls) return 1;
    if (!dtls_events(ssl->dtls, ssl->input, ssl->output)) return 0;
    if (!ssl->cipher && !ssl->dtls->pending && bhash_dtls12_status(ssl->tls) > 0)
        return finish(ssl);
    return 1;
}

int SSL_handle_events(SSL *ssl) {
    if (!ssl || ssl->failed) return 0;
    if (ssl->dtls) {
        if (ssl->verifying) return 0;
        if (pump_dtls(ssl)) return 1;
        fail(ssl, BAD_HANDSHAKE);
        return 0;
    }
    if (!ssl->quic) return 1;
    if (ssl->stream && ssl->parent->role == CLIENT) return SSL_handle_events(ssl->parent);
    SSL *listener = SSL_get0_listener(ssl);
    if (listener) {
        if (!listener_events(listener)) {
            fail(listener, BAD_BIO);
            return 0;
        }
        if (ssl->stream && ssl->parent->failed) ssl->failed = 1;
        return !ssl->failed;
    }
    if (!ssl->quic->conn) return 1;
    if (!quic_events(ssl->quic, ssl->input, ssl->output) || !quic_ready(ssl)) {
        fail(ssl, BAD_HANDSHAKE);
        return 0;
    }
    return 1;
}

static int apply_stream_policy(SSL *ssl) {
    if (!ssl->quic->conn) return 1;
    int reject = ssl->stream_policy == SSL_INCOMING_STREAM_POLICY_REJECT ||
        (ssl->stream_policy == SSL_INCOMING_STREAM_POLICY_AUTO &&
         ssl->stream_mode != SSL_DEFAULT_STREAM_MODE_NONE && ssl->stream_id != UINT64_MAX);
    return (int)bhash_compat_quic_policy(ssl->quic->conn, reject ? (int64_t)ssl->stream_error : -1);
}

int SSL_set_default_stream_mode(SSL *ssl, uint32_t mode) {
    if (!SSL_is_connection(ssl) || ssl->stream_id != UINT64_MAX || ssl->explicit_streams ||
        mode > SSL_DEFAULT_STREAM_MODE_AUTO_UNI) return 0;
    ssl->stream_mode = mode;
    return apply_stream_policy(ssl);
}

int SSL_set_incoming_stream_policy(SSL *ssl, int policy, uint64_t app_error_code) {
    if (!SSL_is_connection(ssl) || policy < SSL_INCOMING_STREAM_POLICY_AUTO ||
        policy > SSL_INCOMING_STREAM_POLICY_REJECT || app_error_code >= (UINT64_C(1) << 62)) return 0;
    ssl->stream_policy = policy;
    ssl->stream_error = app_error_code;
    return apply_stream_policy(ssl);
}

size_t SSL_get_accept_stream_queue_len(SSL *ssl) {
    uint64_t info[2];
    if (!SSL_is_connection(ssl) || !ssl->cipher || ssl->failed || ssl->sent ||
        bhash_quic_status(ssl->quic->conn) != 1 ||
        !bhash_compat_quic_stream(ssl->quic->conn, -1, (uintptr_t)info)) return 0;
    return (size_t)info[1];
}

static SSL *stream_object(SSL *ssl, enum quic_open_mode mode, int no_block) {
    if (!SSL_is_connection(ssl) || ssl->failed || ssl->sent || (ssl->role == SERVER && !ssl->accepted))
        return NULL;
    if (ssl->stream_id == UINT64_MAX) {
        ssl->stream_mode = SSL_DEFAULT_STREAM_MODE_NONE;
        if (!apply_stream_policy(ssl)) return NULL;
    }
    ssl->explicit_streams = 1;
    if (!ssl->cipher && !ssl->quic->conn && ssl->role == CLIENT && ssl->early_limit &&
        ssl->session && ssl->session->early_limit && mode != QUIC_ACCEPT) {
        ssl->early_write = 1;
        if (start_quic_client(ssl) != 1) return NULL;
    }
    if (!ssl->cipher && !bhash_compat_quic_early(ssl->quic->conn) && SSL_do_handshake(ssl) != 1) return NULL;
    SSL *stream = new_ssl(ssl->ctx, ssl);
    if (!stream) return NULL;
    for (;;) {
        if (!SSL_handle_events(ssl)) break;
        if (bhash_quic_status(ssl->quic->conn) != 1 && !bhash_compat_quic_early(ssl->quic->conn)) {
            ssl->error = SSL_ERROR_ZERO_RETURN;
            break;
        }
        int64_t id = bhash_compat_quic_open(ssl->quic->conn, mode);
        if (id >= 0) {
            stream->stream_id = (uint64_t)id;
            stream->input = ssl->input;
            stream->output = ssl->output;
            BIO_up_ref(stream->input);
            BIO_up_ref(stream->output);
            stream->blocking = ssl->blocking;
            stream->cipher = ssl->cipher;
            stream->version = ssl->version;
            stream->selected_size = ssl->selected_size;
            memcpy(stream->selected, ssl->selected, ssl->selected_size);
            ssl->error = SSL_ERROR_NONE;
            return stream;
        }
        if (!ssl->blocking || no_block) {
            ssl->error = SSL_ERROR_WANT_READ;
            break;
        }
        if (!quic_wait(ssl, ssl->quic)) {
            fail(ssl, BAD_BIO);
            break;
        }
    }
    SSL_free(stream);
    return NULL;
}

SSL *SSL_new_stream(SSL *ssl, uint64_t flags) {
    if (flags & ~(SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_NO_BLOCK)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    enum quic_open_mode mode = flags & SSL_STREAM_FLAG_UNI ? QUIC_OPEN_UNI : QUIC_OPEN_BIDI;
    return stream_object(ssl, mode, (flags & SSL_STREAM_FLAG_NO_BLOCK) != 0);
}

SSL *SSL_accept_stream(SSL *ssl, uint64_t flags) {
    if (flags & ~SSL_ACCEPT_STREAM_NO_BLOCK) return NULL;
    return stream_object(ssl, QUIC_ACCEPT, (flags & SSL_ACCEPT_STREAM_NO_BLOCK) != 0);
}

uint64_t SSL_get_stream_id(SSL *ssl) { return ssl && ssl->quic ? ssl->stream_id : UINT64_MAX; }

int SSL_get_stream_type(SSL *ssl) {
    uint64_t id = SSL_get_stream_id(ssl);
    if (id == UINT64_MAX) return SSL_STREAM_TYPE_NONE;
    if (!(id & 2)) return SSL_STREAM_TYPE_BIDI;
    return (int)(id & 1) == (ssl->role == SERVER) ? SSL_STREAM_TYPE_WRITE : SSL_STREAM_TYPE_READ;
}

int SSL_is_stream_local(SSL *ssl) {
    return ssl && ssl->stream ? (int)(ssl->stream_id & 1) == (ssl->role == SERVER) : -1;
}

struct stream_info {
    uint64_t available, read_state, write_state, read_error, write_error;
};

static int stream_info(const SSL *ssl, struct stream_info *info) {
    return ssl && ssl->quic && ssl->stream_id != UINT64_MAX &&
        bhash_compat_quic_stream(ssl->quic->conn, (int64_t)ssl->stream_id, (uintptr_t)info);
}

int SSL_get_stream_read_state(SSL *ssl) {
    struct stream_info info;
    return stream_info(ssl, &info) ? (int)info.read_state : SSL_STREAM_STATE_NONE;
}

int SSL_get_stream_write_state(SSL *ssl) {
    struct stream_info info;
    return stream_info(ssl, &info) ? (int)info.write_state : SSL_STREAM_STATE_NONE;
}

int SSL_get_stream_read_error_code(SSL *ssl, uint64_t *code) {
    struct stream_info info;
    if (!code || !stream_info(ssl, &info)) return -1;
    if (info.read_state == SSL_STREAM_STATE_FINISHED) return 0;
    if (info.read_state != SSL_STREAM_STATE_RESET_REMOTE) return -1;
    *code = info.read_error;
    return 1;
}

int SSL_get_stream_write_error_code(SSL *ssl, uint64_t *code) {
    struct stream_info info;
    if (!code || !stream_info(ssl, &info)) return -1;
    if (info.write_state == SSL_STREAM_STATE_FINISHED) return 0;
    if (info.write_state != SSL_STREAM_STATE_RESET_LOCAL && info.write_state != SSL_STREAM_STATE_RESET_REMOTE)
        return -1;
    *code = info.write_error;
    return 1;
}

static int stream_end(SSL *ssl, int64_t error) {
    if (!(SSL_get_stream_type(ssl) & SSL_STREAM_TYPE_WRITE) || ssl->failed) return 0;
    if (!bhash_compat_quic_finish(ssl->quic->conn, (int64_t)ssl->stream_id, error)) return 0;
    return SSL_handle_events(ssl);
}

int SSL_stream_conclude(SSL *ssl, uint64_t flags) { return !flags && stream_end(ssl, -1); }

int SSL_stream_reset(SSL *ssl, const SSL_STREAM_RESET_ARGS *args, size_t args_len) {
    if ((args && args_len != sizeof(*args)) || (!args && args_len)) return 0;
    uint64_t error = args ? args->quic_error_code : 0;
    return error < (UINT64_C(1) << 62) && stream_end(ssl, (int64_t)error);
}

static int default_stream(SSL *ssl, int incoming) {
    if (ssl->stream_id == UINT64_MAX && ssl->stream_mode != SSL_DEFAULT_STREAM_MODE_NONE && !ssl->explicit_streams) {
        enum quic_open_mode mode = QUIC_ACCEPT;
        if (!incoming) mode = ssl->stream_mode == SSL_DEFAULT_STREAM_MODE_AUTO_UNI ? QUIC_OPEN_UNI : QUIC_OPEN_BIDI;
        int64_t id = bhash_compat_quic_open(ssl->quic->conn, mode);
        if (id < 0) return 0;
        ssl->stream_id = (uint64_t)id;
        if (!apply_stream_policy(ssl)) return -1;
    }
    int direction = incoming ? SSL_STREAM_TYPE_READ : SSL_STREAM_TYPE_WRITE;
    if (SSL_get_stream_type(ssl) & direction) return 1;
    ssl->error = SSL_ERROR_SSL;
    compat_error(BAD_CONFIGURATION);
    return -1;
}

static int start_quic_client(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    if (ssl->role != CLIENT || ctx->maximum == TLS1_2_VERSION || !ssl->param.host[0] ||
        ssl->param.flags || ssl->param.verify_flags || ssl->param.ip_length ||
        ssl->verify.callback || ssl->verify.depth != -1 ||
        ssl->status_mode || ctx->offline.count || ctx->store.roots || ctx->store.file_count || ctx->store.list_count ||
        ctx->key || (ssl->sni && strcmp(ssl->param.host, ssl->sni)) ||
        !ssl->alpn.list[0] || ssl->alpn.length != 1u + ssl->alpn.list[0])
        return fail(ssl, BAD_CONFIGURATION);
    ssl->param.locked = 1;
    struct quic_options options = quic_options(ctx);
    if (ssl->session && !claim_session(ssl)) return fail(ssl, BAD_CONFIGURATION);
    bhash_tls13_session ticket = ssl->session ? ssl->session->ticket : 0;
    const uint64_t *limits = ssl->early_write ? ssl->session->transport : NULL;
    if (!quic_start(ssl->quic, ssl->input, ssl->output, &ctx->store, ssl->param.host, ssl->alpn.list,
                    &options, ticket, limits) || !enable_tickets(ssl) || !apply_stream_policy(ssl))
        return fail(ssl, BAD_CONFIGURATION);
    return 1;
}

static int quic_write_early(SSL *ssl, const void *buf, size_t length, size_t *written) {
    SSL *conn = SSL_get0_connection(ssl);
    if (!conn || conn->role != CLIENT || conn->failed || conn->cipher || !conn->session ||
        conn->session->early_limit != UINT32_MAX || !written || !buf || !length || length > INT_MAX)
        return compat_error(BAD_ARGUMENT);
    if (!conn->quic->conn) {
        conn->early_write = 1;
        if (start_quic_client(conn) != 1) return 0;
    }
    if (!bhash_compat_quic_early(conn->quic->conn)) return compat_error(BAD_CONFIGURATION);
    int ready = default_stream(ssl, 0);
    if (ready < 0) return 0;
    int64_t n = ready ? bhash_compat_quic_write(conn->quic->conn, (int64_t)ssl->stream_id,
                                                (uintptr_t)buf, (int64_t)length) : 0;
    if (n < 0 || !SSL_handle_events(conn)) return 0;
    if (!n) {
        ssl->error = SSL_ERROR_WANT_READ;
        return 0;
    }
    *written = (size_t)n;
    ssl->error = SSL_ERROR_NONE;
    return 1;
}

static int quic_read_early(SSL *ssl, void *buf, size_t length, size_t *readbytes) {
    SSL *conn = SSL_get0_connection(ssl);
    if (!conn || conn->role != SERVER || !conn->accepted || conn->failed || ssl->early_finished ||
        !buf || !length || length > INT_MAX || !readbytes) return compat_error(BAD_ARGUMENT);
    for (;;) {
        if (!SSL_handle_events(conn)) return SSL_READ_EARLY_DATA_ERROR;
        if (bhash_compat_quic_early(conn->quic->conn) ||
            SSL_get_early_data_status(conn) == SSL_EARLY_DATA_ACCEPTED) {
            if (!ssl->stream && !ssl->explicit_streams && ssl->stream_id == UINT64_MAX)
                ssl->stream_mode = SSL_DEFAULT_STREAM_MODE_AUTO_BIDI;
            int ready = default_stream(ssl, 1);
            if (ready < 0) return SSL_READ_EARLY_DATA_ERROR;
            int64_t n = ready ? bhash_compat_quic_read(conn->quic->conn, (int64_t)ssl->stream_id,
                                                       (uintptr_t)buf, (int64_t)length, 1) : 0;
            if (n < 0) return SSL_READ_EARLY_DATA_ERROR;
            if (n > 0) {
                *readbytes = (size_t)n;
                ssl->error = SSL_ERROR_NONE;
                return SSL_READ_EARLY_DATA_SUCCESS;
            }
        }
        if (conn->cipher) {
            ssl->early_finished = 1;
            return SSL_READ_EARLY_DATA_FINISH;
        }
        if (!ssl->blocking) {
            ssl->error = SSL_ERROR_WANT_READ;
            return SSL_READ_EARLY_DATA_ERROR;
        }
        if (!quic_wait(conn, conn->quic)) return SSL_READ_EARLY_DATA_ERROR;
    }
}

static int quic_handshake(SSL *ssl) {
    if (ssl->stream && !ssl->cipher) {
        SSL *conn = ssl->parent;
        int result = quic_handshake(conn);
        ssl->error = conn->error;
        if (result != 1) return result;
        ssl->cipher = conn->cipher;
        ssl->version = conn->version;
        ssl->selected_size = conn->selected_size;
        memcpy(ssl->selected, conn->selected, ssl->selected_size);
    }
    if (!ssl->quic->conn && start_quic_client(ssl) != 1) return -1;
    do {
        if (!SSL_handle_events(ssl)) return -1;
        if (!ssl->quic->pending && ssl->cipher) {
            ssl->error = SSL_ERROR_NONE;
            return 1;
        }
        if (!ssl->blocking) return retry(ssl, ssl->quic->pending ? BHASH_TLS13_WANT_WRITE :
                                        BHASH_TLS13_WANT_READ, BAD_HANDSHAKE);
    } while (quic_wait(ssl, ssl->quic));
    return fail(ssl, BAD_BIO);
}

static int dtls_progress(SSL *ssl) {
    if (!ssl->blocking)
        return retry(ssl, ssl->dtls->pending ? BHASH_TLS13_WANT_WRITE : BHASH_TLS13_WANT_READ, BAD_BIO);
    if (!quic_wait(ssl, NULL)) return fail(ssl, BAD_BIO);
    return SSL_handle_events(ssl) ? 1 : -1;
}

static int dtls_handshake(SSL *ssl) {
    if (ssl->cipher) return 1;
    if (!ssl->tls && !start_dtls(ssl)) return fail(ssl, BAD_CONFIGURATION);
    if (!SSL_handle_events(ssl)) return -1;
    while (!ssl->cipher) {
        if (dtls_progress(ssl) < 0) return -1;
    }
    return 1;
}

static int dtls_read(SSL *ssl, void *buf, int length, int peek) {
    struct dtls_transport *d = ssl->dtls;
    if (!SSL_handle_events(ssl)) return -1;
    while (!d->available && !d->received) {
        if (dtls_progress(ssl) < 0) return -1;
    }
    if (!d->available) return retry(ssl, BHASH_TLS13_CLOSED, BAD_RECORD);
    if (length > d->available) length = d->available;
    memcpy(buf, d->data, (size_t)length);
    if (!peek) {
        compat_clear(d->data, (size_t)d->available);
        d->available = 0;
    }
    return length;
}

static int dtls_write(SSL *ssl, const void *buf, int length) {
    if (ssl->sent || ssl->dtls->received || (size_t)length > DTLS_get_data_mtu(ssl))
        return fail(ssl, BAD_RECORD);
    if (!ssl->write_data) {
        if (bhash_dtls12_write(ssl->tls, (uintptr_t)buf, length) != length) return fail(ssl, BAD_RECORD);
        ssl->write_data = buf;
        ssl->write_size = length;
    }
    if (!SSL_handle_events(ssl)) return -1;
    while (ssl->dtls->pending) {
        if (dtls_progress(ssl) < 0) return -1;
    }
    ssl->write_data = NULL;
    ssl->write_size = 0;
    return length;
}

static int dtls_shutdown(SSL *ssl) {
    int first = !ssl->sent;
    if (first && bhash_dtls12_shutdown(ssl->tls) != 1) return fail(ssl, BAD_RECORD);
    ssl->sent = 1;
    if (!SSL_handle_events(ssl)) return -1;
    while (ssl->dtls->pending) {
        if (dtls_progress(ssl) < 0) return -1;
    }
    if (ssl->dtls->received) return 1;
    if (first) return 0;
    while (!ssl->dtls->received) {
        if (ssl->dtls->available) return retry(ssl, BHASH_TLS13_WANT_READ, BAD_RECORD);
        if (dtls_progress(ssl) < 0) return -1;
    }
    return 1;
}

int SSL_do_handshake(SSL *ssl) {
    if (!ssl || ssl->failed || ssl->selecting || ssl->status_active || ssl->verifying) return -1;
    if (ssl->quic) return quic_handshake(ssl);
    if ((ssl->early_read && !ssl->early_finished) || (ssl->early_write && ssl->write_data))
        return fail(ssl, BAD_CONFIGURATION);
    ssl->early_write = 0;
    BIO_clear_retry_flags(ssl->input);
    BIO_clear_retry_flags(ssl->output);
    ssl->error = SSL_ERROR_NONE;
    if (ssl->dtls) return dtls_handshake(ssl);
    if (ssl->key_update != SSL_KEY_UPDATE_NONE) return send_key_update(ssl);
    if (ssl->post_auth == PHA_SCHEDULED || ssl->post_auth == PHA_QUEUED) return send_client_request(ssl);
    if (ssl->cipher) return 1;
    if (!ssl->tls && !start(ssl)) return fail(ssl, BAD_CONFIGURATION);
    int64_t result = step(ssl);
    if (result != 1) return retry(ssl, result, BAD_HANDSHAKE);
    return finish(ssl) ? 1 : fail(ssl, BAD_HANDSHAKE);
}

int SSL_connect(SSL *ssl) {
    SSL_set_connect_state(ssl);
    if (ssl && ssl->role != CLIENT) return fail(ssl, BAD_CONFIGURATION);
    return SSL_do_handshake(ssl);
}

int SSL_accept(SSL *ssl) {
    SSL_set_accept_state(ssl);
    if (ssl && ssl->role != SERVER) return fail(ssl, BAD_CONFIGURATION);
    return SSL_do_handshake(ssl);
}

int SSL_get_error(const SSL *ssl, int result) {
    if (result > 0) return SSL_ERROR_NONE;
    return ssl && ssl->error ? ssl->error : SSL_ERROR_SYSCALL;
}

static int read_data(SSL *ssl, void *buf, int length, int peek) {
    if (!ssl || ssl->failed) return -1;
    if (!buf || length <= 0 || ssl->write_data) return fail(ssl, BAD_ARGUMENT);
    if (SSL_do_handshake(ssl) != 1) return -1;
    if (ssl->dtls) return dtls_read(ssl, buf, length, peek);
    int64_t n;
    if (ssl->quic) {
        if (peek) return fail(ssl, BAD_CONFIGURATION);
        for (;;) {
            int ready = default_stream(ssl, 1);
            if (ready < 0) return -1;
            n = ready ? bhash_compat_quic_read(ssl->quic->conn, (int64_t)ssl->stream_id,
                                               (uintptr_t)buf, length, 0) : 0;
            if (n > 0) {
                // Return consumed credit before the next blocking read.
                if (!SSL_handle_events(ssl)) return -1;
                return (int)n;
            }
            if (n == -2 || (!n && bhash_quic_status(ssl->quic->conn) == 2))
                return retry(ssl, BHASH_TLS13_CLOSED, BAD_RECORD);
            if (n < 0) {
                ssl->error = SSL_ERROR_SSL;
                return -1;
            }
            if (!ssl->blocking) return retry(ssl, 0, BAD_RECORD);
            if (!quic_wait(ssl, ssl->quic) || !SSL_handle_events(ssl)) return fail(ssl, BAD_BIO);
        }
    }
    if (peek) n = bhash_compat_peek(ssl->tls, (uintptr_t)buf, length, ssl->version);
    else if (ssl->version == TLS1_2_VERSION) n = bhash_tls12_read(ssl->tls, (uintptr_t)buf, length);
    else n = bhash_tls13_read(ssl->tls, (uintptr_t)buf, length);
    if (ssl->post_auth == PHA_WAITING && !finish_client_request(ssl)) return fail(ssl, BAD_RECORD);
    return n > 0 ? (int)n : retry(ssl, n, BAD_RECORD);
}

int SSL_read(SSL *ssl, void *buf, int length) { return read_data(ssl, buf, length, 0); }
int SSL_peek(SSL *ssl, void *buf, int length) { return read_data(ssl, buf, length, 1); }

int SSL_write(SSL *ssl, const void *buf, int length) {
    if (!ssl || ssl->failed) return -1;
    if (!buf || length <= 0 || (ssl->write_data && (buf != ssl->write_data || length != ssl->write_size)))
        return fail(ssl, BAD_ARGUMENT);
    if (SSL_do_handshake(ssl) != 1) return -1;
    if (ssl->dtls) return dtls_write(ssl, buf, length);
    if (ssl->quic) {
        for (;;) {
            int ready = default_stream(ssl, 0);
            if (ready < 0) return -1;
            int64_t n = ready ? bhash_compat_quic_write(ssl->quic->conn, (int64_t)ssl->stream_id,
                                                        (uintptr_t)buf, length) : 0;
            if (n > 0) return SSL_handle_events(ssl) ? (int)n : -1;
            if (n < 0) {
                ssl->error = SSL_ERROR_SSL;
                return -1;
            }
            if (!ssl->blocking) return retry(ssl, BHASH_TLS13_WANT_READ, BAD_RECORD);
            if (!quic_wait(ssl, ssl->quic) || !SSL_handle_events(ssl)) return fail(ssl, BAD_BIO);
        }
    }
    ssl->write_data = buf;
    ssl->write_size = length;
    while (ssl->written < length) {
        uintptr_t data = (uintptr_t)(ssl->write_data + ssl->written);
        int64_t n = ssl->version == TLS1_2_VERSION ? bhash_tls12_write(ssl->tls, data, length - ssl->written)
                                                   : bhash_tls13_write(ssl->tls, data, length - ssl->written);
        if (n <= 0) return retry(ssl, n, BAD_RECORD);
        ssl->written += (int)n;
    }
    int64_t result = bhash_bio_flush(ssl->output->native);
    if (result != 1) return retry(ssl, result, BAD_RECORD);
    ssl->write_data = NULL;
    ssl->written = 0;
    return length;
}

int SSL_read_ex(SSL *ssl, void *buf, size_t length, size_t *readbytes) {
    if (!readbytes) return 0;
    int n = SSL_read(ssl, buf, length > INT_MAX ? INT_MAX : (int)length);
    *readbytes = n > 0 ? (size_t)n : 0;
    return n > 0;
}

int SSL_peek_ex(SSL *ssl, void *buf, size_t length, size_t *readbytes) {
    if (!readbytes) return 0;
    int n = SSL_peek(ssl, buf, length > INT_MAX ? INT_MAX : (int)length);
    *readbytes = n > 0 ? (size_t)n : 0;
    return n > 0;
}

int SSL_write_ex(SSL *ssl, const void *buf, size_t length, size_t *written) {
    if (!written) return 0;
    *written = 0;
    if (length > INT_MAX) {
        if (ssl) fail(ssl, BAD_ARGUMENT);
        return 0;
    }
    int n = SSL_write(ssl, buf, (int)length);
    if (n > 0) *written = (size_t)n;
    return n > 0;
}

int SSL_pending(const SSL *ssl) {
    if (ssl && ssl->dtls) return ssl->failed ? 0 : ssl->dtls->available;
    if (ssl && ssl->quic) {
        struct stream_info info;
        return !ssl->failed && stream_info(ssl, &info) ? (int)info.available : 0;
    }
    uint64_t info[3];
    return ssl && ssl->tls && ssl->cipher && !ssl->failed && bhash_compat_tls_info(ssl->tls, (uintptr_t)info)
        ? (int)info[1] : 0;
}

int SSL_get_shutdown(const SSL *ssl) {
    if (ssl && ssl->dtls) return (ssl->sent ? SSL_SENT_SHUTDOWN : 0) |
                                 (ssl->dtls->received ? SSL_RECEIVED_SHUTDOWN : 0);
    if (ssl && ssl->quic) {
        if (ssl->stream) ssl = ssl->parent;
        if (ssl->sent) return SSL_SENT_SHUTDOWN;
        return ssl->quic->conn && bhash_quic_status(ssl->quic->conn) == 2 ? SSL_RECEIVED_SHUTDOWN : 0;
    }
    uint64_t info[3];
    if (!ssl || !ssl->cipher || ssl->failed || !bhash_compat_tls_info(ssl->tls, (uintptr_t)info)) return 0;
    return (info[2] & 1 ? SSL_RECEIVED_SHUTDOWN : 0) | (info[2] & 2 ? SSL_SENT_SHUTDOWN : 0);
}

int SSL_shutdown(SSL *ssl) {
    if (!ssl || ssl->failed) return -1;
    if (!ssl->cipher || ssl->write_data) return fail(ssl, BAD_CONFIGURATION);
    if (ssl->dtls) return dtls_shutdown(ssl);
    if (ssl->quic) {
        if (ssl->stream) return SSL_stream_conclude(ssl, 0) ? 1 : -1;
        // CONNECTION_CLOSE takes priority over stream frames. Let the
        // normal event loop transmit queued bytes and FIN first.
        while (ssl->blocking && !ssl->sent && (ssl->quic->pending || bhash_compat_quic_queued(ssl->quic->conn))) {
            if (!SSL_handle_events(ssl)) return -1;
            if (!ssl->quic->pending && !bhash_compat_quic_queued(ssl->quic->conn)) break;
            if (!quic_wait(ssl, ssl->quic)) return fail(ssl, BAD_BIO);
        }
        if (!ssl->sent && bhash_quic_close(ssl->quic->conn) != 1) return fail(ssl, BAD_RECORD);
        ssl->sent = 1;
        if (!SSL_handle_events(ssl)) return -1;
        return ssl->quic->pending ? retry(ssl, BHASH_TLS13_WANT_WRITE, BAD_RECORD) : 1;
    }
    if (ssl->post_auth != PHA_IDLE) return fail(ssl, BAD_CONFIGURATION);
    if (ssl->key_update != SSL_KEY_UPDATE_NONE && send_key_update(ssl) != 1) return -1;
    BIO_clear_retry_flags(ssl->input);
    BIO_clear_retry_flags(ssl->output);
    ssl->error = SSL_ERROR_NONE;
    int64_t result = ssl->version == TLS1_2_VERSION ? bhash_tls12_shutdown(ssl->tls) : bhash_tls13_shutdown(ssl->tls);
    if (result != 1) return retry(ssl, result, BAD_RECORD);
    if (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) return 1;
    if (!ssl->sent) {
        ssl->sent = 1;
        return 0;
    }
    unsigned char discard[1024];
    do {
        result = ssl->version == TLS1_2_VERSION ? bhash_tls12_read(ssl->tls, (uintptr_t)discard, sizeof(discard))
                                                : bhash_tls13_read(ssl->tls, (uintptr_t)discard, sizeof(discard));
    } while (result > 0);
    return result == BHASH_TLS13_CLOSED ? 1 : retry(ssl, result, BAD_RECORD);
}

int SSL_version(const SSL *ssl) { return ssl && ssl->cipher && !ssl->failed ? ssl->version : 0; }
const char *SSL_get_version(const SSL *ssl) {
    int version = SSL_version(ssl);
    if (version == DTLS1_2_VERSION) return "DTLSv1.2";
    if (version == TLS1_2_VERSION) return "TLSv1.2";
    return version == TLS1_3_VERSION ? "TLSv1.3" : "unknown";
}
const SSL_CIPHER *SSL_get_current_cipher(const SSL *ssl) { return ssl ? ssl->cipher : NULL; }
const char *SSL_CIPHER_get_name(const SSL_CIPHER *cipher) { return cipher ? cipher->name : "(NONE)"; }

long SSL_get_verify_result(const SSL *ssl) {
    if (ssl && ssl->verify_error) return (long)ssl->verify_error;
    if (ssl && ssl->status_active && ssl->role == CLIENT) return X509_V_OK;
    return ssl && ssl->cipher && !ssl->failed ? X509_V_OK : X509_V_ERR_UNSPECIFIED;
}

static int peer_available(const SSL *ssl) {
    return ssl && (ssl->verifying || ssl->status_active || (ssl->cipher && !ssl->failed));
}

STACK_OF(X509) *SSL_get_peer_cert_chain(const SSL *ssl) {
    return peer_available(ssl) ? ssl->identity.chain : NULL;
}

STACK_OF(X509) *SSL_get0_verified_chain(const SSL *ssl) {
    return peer_available(ssl) ? ssl->identity.verified : NULL;
}

X509 *SSL_get0_peer_certificate(const SSL *ssl) { return peer_available(ssl) ? ssl->identity.leaf : NULL; }
X509 *SSL_get1_peer_certificate(const SSL *ssl) {
    X509 *cert = SSL_get0_peer_certificate(ssl);
    return X509_up_ref(cert) ? cert : NULL;
}
