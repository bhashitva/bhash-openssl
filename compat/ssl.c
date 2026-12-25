#include "internal.h"

struct ssl_method_st { enum role role; };
static const SSL_METHOD any = {UNSET}, client = {CLIENT}, server = {SERVER};
const SSL_METHOD *TLS_method(void) { return &any; }
const SSL_METHOD *TLS_client_method(void) { return &client; }
const SSL_METHOD *TLS_server_method(void) { return &server; }

struct ssl_cipher_st { int id; const char *name; };
static const SSL_CIPHER suites[] = {
    {4865, "TLS_AES_128_GCM_SHA256"},
    {4866, "TLS_AES_256_GCM_SHA384"},
    {4867, "TLS_CHACHA20_POLY1305_SHA256"}
};

struct protocols {
    unsigned char list[1024];
    unsigned int length;
};

struct verification {
    int mode, depth;
    SSL_verify_cb callback;
};

struct ssl_ctx_st {
    atomic_uint refs;
    const SSL_METHOD *method;
    int cipher;
    struct verification verify;
    char *file, *directory;
    X509 *certs[32];
    size_t count;
    EVP_PKEY *key;
    struct protocols alpn;
    int (*servername)(SSL *, int *, void *);
    void *servername_arg;
    SSL_CTX_alpn_select_cb_func select;
    void *arg;
};

struct ssl_st {
    SSL_CTX *ctx, *initial_ctx;
    enum role role;
    struct verification verify;
    BIO *input, *output;
    X509_VERIFY_PARAM param;
    uint64_t identity_error;
    char *sni;
    char server_name[254];
    int selecting;
    struct protocols alpn;
    unsigned char selected[255];
    unsigned int selected_size;
    bhash_tls13 tls;
    struct {
        uint64_t length;
        unsigned char data[32768];
    } *capture;
    X509 *peer;
    const SSL_CIPHER *cipher;
    int error, failed, sent;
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
    atomic_init(&ctx->refs, 1);
    ctx->method = method;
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

void SSL_CTX_free(SSL_CTX *ctx) {
    if (!ctx || atomic_fetch_sub(&ctx->refs, 1) != 1) return;
    clear_chain(ctx);
    EVP_PKEY_free(ctx->key);
    free(ctx->file);
    free(ctx->directory);
    free(ctx);
}

int SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version) {
    return (ctx && (!version || version == TLS1_3_VERSION)) || compat_error(BAD_CONFIGURATION);
}

int SSL_CTX_set_max_proto_version(SSL_CTX *ctx, int version) {
    return SSL_CTX_set_min_proto_version(ctx, version);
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

int SSL_CTX_get_verify_mode(const SSL_CTX *ctx) { return ctx ? ctx->verify.mode : SSL_VERIFY_NONE; }

void SSL_CTX_set_verify_depth(SSL_CTX *ctx, int depth) {
    if (ctx) ctx->verify.depth = depth;
}

int SSL_CTX_get_verify_depth(const SSL_CTX *ctx) { return ctx ? ctx->verify.depth : -1; }

void SSL_set_verify(SSL *ssl, int mode, SSL_verify_cb callback) {
    if (ssl && !ssl->tls) {
        ssl->verify.mode = mode;
        if (callback) ssl->verify.callback = callback;
    }
}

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

static int set_trust(SSL_CTX *ctx, const char *file, const char *directory) {
    if (!ctx || !bhash_compat_trust((uintptr_t)file, (uintptr_t)directory))
        return compat_error(BAD_TRUST);
    char *f = copy_string(file), *d = copy_string(directory);
    if ((file && !f) || (directory && !d)) {
        free(f);
        free(d);
        return compat_error(NO_MEMORY);
    }
    free(ctx->file);
    free(ctx->directory);
    ctx->file = f;
    ctx->directory = d;
    return 1;
}

int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *file, const char *directory) {
    return (file || directory) ? set_trust(ctx, file, directory) : compat_error(BAD_ARGUMENT);
}

int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx) { return set_trust(ctx, NULL, NULL); }

int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *cert) {
    if (!ctx || !X509_up_ref(cert)) return compat_error(BAD_CERT);
    clear_chain(ctx);
    ctx->certs[ctx->count++] = cert;
    return 1;
}

int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *key) {
    if (!ctx || !EVP_PKEY_up_ref(key)) return compat_error(BAD_KEY);
    EVP_PKEY_free(ctx->key);
    ctx->key = key;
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
    return !ssl || ssl->tls || set_alpn(&ssl->alpn, list, length);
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
                                      (uintptr_t)ctx->key->der, ctx->key->length))
        return -SSL_AD_INTERNAL_ERROR;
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
    return size;
}

SSL *SSL_new(SSL_CTX *ctx) {
    if (!ctx) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    SSL *ssl = calloc(1, sizeof(*ssl));
    if (!ssl) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    SSL_CTX_up_ref(ctx);
    ssl->ctx = ctx;
    ssl->initial_ctx = ctx;
    ssl->role = ctx->method->role;
    ssl->verify = ctx->verify;
    ssl->alpn = ctx->alpn;
    return ssl;
}

SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl) { return ssl ? ssl->ctx : NULL; }

SSL_CTX *SSL_set_SSL_CTX(SSL *ssl, SSL_CTX *ctx) {
    if (!ssl || (ssl->tls && !ssl->selecting)) {
        compat_error(BAD_CONFIGURATION);
        return NULL;
    }
    if (!ctx) ctx = ssl->initial_ctx;
    if (ctx->method->role != UNSET && ssl->role != UNSET && ctx->method->role != ssl->role) {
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
    if (ssl->output != ssl->input) BIO_free(ssl->output);
    BIO_free(ssl->input);
}

void SSL_free(SSL *ssl) {
    if (!ssl) return;
    if (ssl->tls) bhash_tls13_free(ssl->tls);
    release_bios(ssl);
    if (ssl->ctx != ssl->initial_ctx) SSL_CTX_free(ssl->ctx);
    SSL_CTX_free(ssl->initial_ctx);
    X509_free(ssl->peer);
    free(ssl->capture);
    free(ssl->sni);
    free(ssl);
}

void SSL_set_bio(SSL *ssl, BIO *input, BIO *output) {
    if (!ssl || ssl->tls) {
        compat_error(BAD_CONFIGURATION);
        return;
    }
    if (ssl->input != input && ssl->input != output) BIO_free(ssl->input);
    if (ssl->output != ssl->input && ssl->output != input && ssl->output != output)
        BIO_free(ssl->output);
    ssl->input = input;
    ssl->output = output;
}

BIO *SSL_get_rbio(const SSL *ssl) { return ssl ? ssl->input : NULL; }
BIO *SSL_get_wbio(const SSL *ssl) { return ssl ? ssl->output : NULL; }

int SSL_set_fd(SSL *ssl, int fd) {
    if (!ssl || ssl->tls) return compat_error(BAD_CONFIGURATION);
    BIO *bio = BIO_new_socket(fd, BIO_NOCLOSE);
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
    return ssl && !ssl->tls && set_name(&ssl->sni, name);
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
    if (result == BHASH_TLS13_WANT_WRITE) ssl->error = SSL_ERROR_WANT_WRITE;
    else if (result == BHASH_TLS13_WANT_READ || result == 0) ssl->error = SSL_ERROR_WANT_READ;
    else if (result == BHASH_TLS13_CLOSED) {
        ssl->error = SSL_ERROR_ZERO_RETURN;
        return 0;
    } else return fail(ssl, reason);
    return -1;
}

static int start(SSL *ssl) {
    SSL_CTX *ctx = ssl->ctx;
    X509_VERIFY_PARAM *param = &ssl->param;
    param->locked = 1;
    int mode = ssl->verify.mode;
    int flags = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE;
    if (!ssl->input || !ssl->output || ssl->verify.callback || ssl->role == UNSET ||
        (mode & ~flags) || (mode && !(mode & SSL_VERIFY_PEER)) || ssl->verify.depth < -1 ||
        (ctx->method->role != UNSET && ctx->method->role != ssl->role)) return 0;
    if (ssl->role == CLIENT || (mode & SSL_VERIFY_PEER)) {
        ssl->capture = calloc(1, sizeof(*ssl->capture));
        if (!ssl->capture) return 0;
    }
    if (ssl->role == CLIENT) {
        if ((!param->host[0] && !param->ip_length) || (param->flags & ~COMPAT_HOST_FLAGS) ||
            (ctx->key != NULL) != (ctx->count != 0)) return 0;
        uintptr_t reference[] = {
            (uintptr_t)param->host, strlen(param->host),
            (uintptr_t)param->ip, param->ip_length,
            param->flags & X509_CHECK_FLAG_NO_WILDCARDS,
            (uintptr_t)param->peername, (uintptr_t)&ssl->identity_error
        };
        uintptr_t presentation[] = {
            ssl->sni ? (uintptr_t)ssl->sni : UINTPTR_MAX,
            (uintptr_t)ctx->cipher, 0
        };
        ssl->tls = bhash_compat_client((uintptr_t)ctx->file, (uintptr_t)ctx->directory,
            (uintptr_t)reference, ssl->input->native, ssl->output->native,
            (uintptr_t)ssl->alpn.list, ssl->alpn.length, (uintptr_t)presentation);
        if (ssl->tls && ctx->key) {
            bhash_tls13_der_certificate chain[32];
            certificate_chain(ctx, chain);
            if (!bhash_tls13_client_set_certificate(ssl->tls, (uintptr_t)chain, ctx->count,
                                                    (uintptr_t)ctx->key->der, ctx->key->length)) return 0;
        }
    } else {
        if (param->host[0] || param->ip_length) return 0;
        if (!ctx->servername && (!ctx->key || !ctx->count)) return 0;
        ssl->tls = bhash_compat_server(ssl->input->native, ssl->output->native, ctx->cipher,
            (uintptr_t)select_site, (uintptr_t)select_alpn, (uintptr_t)ssl);
    }
    if (!ssl->tls) return 0;
    if (!ssl->capture) return 1;
    return (int)bhash_compat_verify_peer(ssl->tls, (uintptr_t)ctx->file, (uintptr_t)ctx->directory,
        mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT, (uintptr_t)ssl->capture, ssl->verify.depth);
}

static int finish(SSL *ssl) {
    uint64_t info[3];
    if (!bhash_compat_tls_info(ssl->tls, (uintptr_t)info)) return 0;
    int64_t length = bhash_tls13_get_alpn(ssl->tls, (uintptr_t)ssl->selected, sizeof(ssl->selected));
    if (length < 0) return 0;
    ssl->selected_size = (unsigned int)length;
    if (ssl->capture && ssl->capture->length) {
        const unsigned char *p = ssl->capture->data;
        size_t n = (size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2];
        if (ssl->capture->length > sizeof(ssl->capture->data) || n + 3 > ssl->capture->length) return 0;
        p += 3;
        ssl->peer = d2i_X509(NULL, &p, (long)n);
        if (!ssl->peer || ssl->peer->length != n) return 0;
    } else if (ssl->role == CLIENT || (ssl->verify.mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT)) {
        return 0;
    }
    free(ssl->capture);
    ssl->capture = NULL;
    for (size_t i = 0; i < 3; i++) {
        if (info[0] == (uint64_t)suites[i].id) {
            ssl->cipher = &suites[i];
            ssl->param.authenticated = 1;
            return 1;
        }
    }
    return 0;
}

void SSL_set_connect_state(SSL *ssl) { if (ssl && !ssl->tls) ssl->role = CLIENT; }
void SSL_set_accept_state(SSL *ssl) { if (ssl && !ssl->tls) ssl->role = SERVER; }
int SSL_is_init_finished(const SSL *ssl) { return ssl && ssl->cipher && !ssl->failed; }

int SSL_do_handshake(SSL *ssl) {
    if (!ssl || ssl->failed) return -1;
    ssl->error = SSL_ERROR_NONE;
    if (ssl->cipher) return 1;
    if (!ssl->tls && !start(ssl)) return fail(ssl, BAD_CONFIGURATION);
    int64_t result = bhash_tls13_step(ssl->tls);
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

int SSL_read(SSL *ssl, void *buf, int length) {
    if (!ssl || ssl->failed) return -1;
    if (!buf || length <= 0 || ssl->write_data) return fail(ssl, BAD_ARGUMENT);
    if (SSL_do_handshake(ssl) != 1) return -1;
    int64_t n = bhash_tls13_read(ssl->tls, (uintptr_t)buf, length);
    return n > 0 ? (int)n : retry(ssl, n, BAD_RECORD);
}

int SSL_write(SSL *ssl, const void *buf, int length) {
    if (!ssl || ssl->failed) return -1;
    if (!buf || length <= 0 || (ssl->write_data && (buf != ssl->write_data || length != ssl->write_size)))
        return fail(ssl, BAD_ARGUMENT);
    if (SSL_do_handshake(ssl) != 1) return -1;
    ssl->write_data = buf;
    ssl->write_size = length;
    while (ssl->written < length) {
        int64_t n = bhash_tls13_write(ssl->tls, (uintptr_t)(ssl->write_data + ssl->written),
                                      length - ssl->written);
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
    uint64_t info[3];
    return SSL_is_init_finished(ssl) && bhash_compat_tls_info(ssl->tls, (uintptr_t)info)
        ? (int)info[1] : 0;
}

int SSL_get_shutdown(const SSL *ssl) {
    uint64_t info[3];
    if (!SSL_is_init_finished(ssl) || !bhash_compat_tls_info(ssl->tls, (uintptr_t)info)) return 0;
    return (info[2] & 1 ? SSL_RECEIVED_SHUTDOWN : 0) | (info[2] & 2 ? SSL_SENT_SHUTDOWN : 0);
}

int SSL_shutdown(SSL *ssl) {
    if (!ssl || ssl->failed) return -1;
    if (!ssl->cipher || ssl->write_data) return fail(ssl, BAD_CONFIGURATION);
    ssl->error = SSL_ERROR_NONE;
    int64_t result = bhash_tls13_shutdown(ssl->tls);
    if (result != 1) return retry(ssl, result, BAD_RECORD);
    if (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) return 1;
    if (!ssl->sent) {
        ssl->sent = 1;
        return 0;
    }
    unsigned char discard[1024];
    do {
        result = bhash_tls13_read(ssl->tls, (uintptr_t)discard, sizeof(discard));
    } while (result > 0);
    return result == BHASH_TLS13_CLOSED ? 1 : retry(ssl, result, BAD_RECORD);
}

int SSL_version(const SSL *ssl) { return SSL_is_init_finished(ssl) ? TLS1_3_VERSION : 0; }
const char *SSL_get_version(const SSL *ssl) { return SSL_version(ssl) ? "TLSv1.3" : "unknown"; }
const SSL_CIPHER *SSL_get_current_cipher(const SSL *ssl) { return ssl ? ssl->cipher : NULL; }
const char *SSL_CIPHER_get_name(const SSL_CIPHER *cipher) { return cipher ? cipher->name : "(NONE)"; }

long SSL_get_verify_result(const SSL *ssl) {
    if (ssl && ssl->identity_error) return (long)ssl->identity_error;
    return SSL_is_init_finished(ssl) ? X509_V_OK : X509_V_ERR_UNSPECIFIED;
}

X509 *SSL_get0_peer_certificate(const SSL *ssl) { return ssl ? ssl->peer : NULL; }
X509 *SSL_get1_peer_certificate(const SSL *ssl) {
    X509 *cert = SSL_get0_peer_certificate(ssl);
    return X509_up_ref(cert) ? cert : NULL;
}
