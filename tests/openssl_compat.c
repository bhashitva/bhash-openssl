#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void check(int ok, int line) {
    if (ok) return;
    fprintf(stderr, "OpenSSL compatibility failure at line %d\n", line);
    unsigned long code;
    while ((code = ERR_get_error()) != 0) {
        char error[256];
        ERR_error_string_n(code, error, sizeof(error));
        fprintf(stderr, "%s\n", error);
    }
    exit(1);
}
#define CHECK(condition) check(!!(condition), __LINE__)

static const char host[] = "server.example.test";
static const char alternate[] = "other.example.test";
static const unsigned char offers[] = "\x02h2\x08http/1.1";
static const char cipher[] = "TLS_AES_128_GCM_SHA256";
static const char *const suites12[] = {
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305"
};

static size_t load(const char *path, unsigned char *data, size_t capacity) {
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(fopen_s(&file, path, "rb") == 0);
#else
    FILE *file = fopen(path, "rb");
#endif
    CHECK(file);
    size_t length = fread(data, 1, capacity, file);
    CHECK(length && fgetc(file) == EOF && !ferror(file));
    fclose(file);
    return length;
}

static void crypto_test(void) {
    unsigned char der[8192], digest[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
    size_t length = load("compat-leaf.der", der, sizeof(der));
    const unsigned char *cursor = der;
    X509 *cert = d2i_X509(NULL, &cursor, (long)length);
    CHECK(cert && cursor == der + length && X509_get_version(cert) == 2);
    unsigned char *encoded = NULL;
    CHECK(i2d_X509(cert, &encoded) == (int)length && !memcmp(der, encoded, length));
    OPENSSL_free(encoded);
    char name[128];
    CHECK(X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, name, sizeof(name)) > 0);
    CHECK(X509_NAME_get_text_by_NID(X509_get_issuer_name(cert), NID_commonName, name, sizeof(name)) > 0);
    const EVP_MD *methods[] = {EVP_sha256(), EVP_sha384(), EVP_sha512()};
    const char *files[] = {"compat.sha256", "compat.sha384", "compat.sha512"};
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx);
    for (int i = 0; i < 3; i++) {
        unsigned int n;
        size_t size = load(files[i], expected, sizeof(expected));
        CHECK(X509_digest(cert, methods[i], digest, &n) && n == size && !memcmp(expected, digest, n));
        CHECK(EVP_DigestInit_ex(ctx, methods[i], NULL));
        for (size_t j = 0; j < length; j++) CHECK(EVP_DigestUpdate(ctx, der + j, 1));
        CHECK(EVP_DigestFinal_ex(ctx, digest, &n) && n == size && !memcmp(expected, digest, n));
    }
    EVP_MD_CTX_free(ctx);
    unsigned char pem[8192];
    size_t size = load("compat-key.pem", pem, sizeof(pem));
    BIO *view = BIO_new_mem_buf(pem, (int)size);
    EVP_PKEY *key = PEM_read_bio_PrivateKey(view, NULL, NULL, NULL);
    CHECK(key && EVP_PKEY_id(key) == EVP_PKEY_EC && X509_check_private_key(cert, key));
    EVP_PKEY_free(key);
    BIO_free(view);
    X509_free(cert);
    cursor = der;
    CHECK(!d2i_X509(NULL, &cursor, (long)length - 1) && cursor == der);
    CHECK(ERR_peek_error() && ERR_get_error());
    ERR_clear_error();
    CHECK(!ERR_peek_error());
    puts("OpenSSL compatibility X509, EVP, PEM and ERR passed");
}

static void san_checks(void) {
    unsigned char der[8192];
    size_t length = load("compat-san.der", der, sizeof(der));
    const unsigned char *cursor = der;
    X509 *cert = d2i_X509(NULL, &cursor, (long)length);
    CHECK(cert);
    unsigned int flags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
    char *matched = NULL;
    CHECK(X509_check_host(cert, "MiXeD.api.example.test", 0, flags, &matched) == 1);
    CHECK(matched && !strcmp(matched, "*.api.example.test"));
    OPENSSL_free(matched);
    CHECK(X509_check_host(cert, "api.example.test", 0, flags, NULL) == 0);
    CHECK(X509_check_host(cert, "deep.a.api.example.test", 0, flags, NULL) == 0);
    CHECK(X509_check_host(cert, "a.api.example.test", 0, X509_CHECK_FLAG_NO_WILDCARDS, NULL) == 0);
    CHECK(X509_check_host(cert, "a.api.example.test\0suffix", 25, flags, NULL) == -2);
    CHECK(X509_check_ip_asc(cert, "2001:0DB8:0:0:0:0:0:1", 0) == 1);
    CHECK(X509_check_ip_asc(cert, "2001:db8::2", 0) == 0);
    CHECK(X509_check_ip_asc(cert, "192.0.2.7", 0) == 0);
    const unsigned char ip[] = {127, 0, 0, 1};
    CHECK(X509_check_ip(cert, ip, sizeof(ip), 0) == 1);
    CHECK(X509_check_ip(cert, ip, 3, 0) <= 0);
    X509_free(cert);
    puts("OpenSSL compatibility X509 wildcard and IP SAN checks passed");
}

static int select_protocol(SSL *ssl, const unsigned char **out, unsigned char *length,
                           const unsigned char *in, unsigned int size, void *arg) {
    (void)ssl;
    static const unsigned char supported[] = "\x08http/1.1";
    static const unsigned char h2[] = "\x02h2";
    const unsigned char *list = arg ? h2 : supported;
    unsigned int list_size = arg ? sizeof(h2)-1 : sizeof(supported)-1;
    unsigned char *selected;
    if (SSL_select_next_proto(&selected, length, list, list_size, in, size)
            != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}

static int send_status(SSL *ssl, void *arg) {
    const char *file = arg;
    CHECK(SSL_get_tlsext_status_type(ssl) == TLSEXT_STATUSTYPE_ocsp);
    CHECK(SSL_get_certificate(ssl));
    unsigned char bytes[16384];
    size_t size = load(file, bytes, sizeof(bytes));
    unsigned char *response = OPENSSL_malloc(size);
    CHECK(response);
    memcpy(response, bytes, size);
    CHECK(SSL_set_tlsext_status_ocsp_resp(ssl, response, (int)size));
    return SSL_TLSEXT_ERR_OK;
}

static void set_status_callback(SSL_CTX *ctx, int (*callback)(SSL *, void *), void *arg) {
    int (*actual)(SSL *, void *) = NULL;
    void *actual_arg = NULL;
    CHECK(SSL_CTX_set_tlsext_status_cb(ctx, callback));
    CHECK(SSL_CTX_set_tlsext_status_arg(ctx, arg));
    CHECK(SSL_CTX_get_tlsext_status_cb(ctx, &actual) && actual == callback);
    CHECK(SSL_CTX_get_tlsext_status_arg(ctx, &actual_arg) && actual_arg == arg);
}

static int receive_status(SSL *ssl, void *arg) {
    unsigned char *response = NULL;
    long length = SSL_get_tlsext_status_ocsp_resp(ssl, &response);
    CHECK(SSL_get_tlsext_status_type(ssl) == TLSEXT_STATUSTYPE_ocsp);
    if (!arg) {
        CHECK(!response && length == -1);
        return 1;
    }
    unsigned char expected[16384];
    size_t size = load(arg, expected, sizeof(expected));
    CHECK(length == (long)size && response && !memcmp(response, expected, size));
    return 1;
}

enum authentication { SERVER_ONLY, OPTIONAL, REQUIRED };

static SSL_CTX *make_context(int server, enum authentication auth, const char *ca) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_ciphersuites(ctx, cipher));
    if (server || auth != SERVER_ONLY) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, server ? "compat-chain.pem" : "compat-client.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, server ? "compat-key.pem" : "compat-client.key", SSL_FILETYPE_PEM));
        CHECK(SSL_CTX_check_private_key(ctx));
    }
    if (!server || auth != SERVER_ONLY) {
        CHECK(SSL_CTX_load_verify_locations(ctx, ca, NULL));
        SSL_CTX_set_verify_depth(ctx, 2);
        CHECK(SSL_CTX_get_verify_depth(ctx) == 2);
    }
    if (server) {
        if (auth != SERVER_ONLY) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        CHECK(SSL_CTX_set_alpn_protos(ctx, offers, sizeof(offers)-1) == 0);
    }
    return ctx;
}

static SSL *endpoint(int server, const char *expected_host, enum authentication auth, const char *ca) {
    SSL_CTX *ctx = make_context(server, auth, ca);
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl && SSL_get_verify_mode(ssl) == SSL_CTX_get_verify_mode(ctx));
    CHECK(SSL_get_verify_depth(ssl) == SSL_CTX_get_verify_depth(ctx));
    if (server && auth == REQUIRED) {
        SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        CHECK(SSL_get_verify_mode(ssl) == (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT));
    }
    SSL_CTX_free(ctx);
    if (!server) {
        CHECK(SSL_set1_host(ssl, expected_host));
        CHECK(SSL_set_tlsext_host_name(ssl, host));
    }
    return ssl;
}

static int callback_depth, callback_error, callback_error_depth;
static int reject_depth = -1;

static int inspect_chain(int ok, X509_STORE_CTX *ctx) {
    SSL *ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(ctx);
    int depth = X509_STORE_CTX_get_error_depth(ctx);
    CHECK(ssl && X509_STORE_CTX_get0_store(ctx) && X509_STORE_CTX_get0_param(ctx));
    CHECK(X509_STORE_CTX_get0_cert(ctx) == sk_X509_value(chain, 0));
    CHECK(X509_STORE_CTX_get_current_cert(ctx) == sk_X509_value(chain, depth));
    CHECK(X509_STORE_CTX_get0_untrusted(ctx) && X509_STORE_CTX_get_verify_cb(ctx) == inspect_chain);
    CHECK(sk_X509_value(X509_STORE_CTX_get0_untrusted(ctx), 0) == X509_STORE_CTX_get0_cert(ctx));
    if (!ok) {
        callback_error = X509_STORE_CTX_get_error(ctx);
        callback_error_depth = depth;
        CHECK(callback_error != X509_V_OK);
        return 0;
    }
    CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_OK && depth == callback_depth--);
    if (depth == reject_depth) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    return 1;
}

static void watch_chain(SSL *ssl, int reject) {
    callback_depth = 2;
    callback_error = 0;
    callback_error_depth = -1;
    reject_depth = reject;
    SSL_set_verify(ssl, SSL_get_verify_mode(ssl), inspect_chain);
    SSL_set_verify(ssl, SSL_get_verify_mode(ssl), NULL);
    CHECK(SSL_get_verify_callback(ssl) == inspect_chain);
}

static void check_chain(SSL *ssl, int server, int includes_root) {
    STACK_OF(X509) *sent = SSL_get_peer_cert_chain(ssl);
    STACK_OF(X509) *verified = SSL_get0_verified_chain(ssl);
    int sent_count = 2 - server + includes_root;
    CHECK(callback_depth == -1 && !callback_error);
    CHECK(sk_X509_num(verified) == 3 && sk_X509_num(sent) == sent_count);
    CHECK(sk_X509_value(verified, 0) == SSL_get0_peer_certificate(ssl));
    for (int i = 0; i < 2 - server; ++i)
        CHECK(sk_X509_value(sent, i) == sk_X509_value(verified, i + server));
    if (includes_root) {
        unsigned char actual[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
        unsigned int a, b;
        CHECK(X509_digest(sk_X509_value(sent, sent_count - 1), EVP_sha256(), actual, &a));
        CHECK(X509_digest(sk_X509_value(verified, 2), EVP_sha256(), expected, &b));
        CHECK(a == b && !memcmp(actual, expected, a));
    }
    CHECK(!sk_X509_value(verified, -1) && !sk_X509_value(verified, 3));
    unsigned char der[8192];
    size_t length = load("compat-issuer.der", der, sizeof(der));
    const unsigned char *cursor = der;
    X509 *issuer = d2i_X509(NULL, &cursor, (long)length);
    unsigned char *encoded = NULL;
    CHECK(issuer && i2d_X509(sk_X509_value(verified, 1), &encoded) == (int)length);
    CHECK(!memcmp(der, encoded, length));
    OPENSSL_free(encoded);
    X509_free(issuer);
}

static int tls12_profile(const char *profile) {
    if (!strcmp(profile, "ec")) return 0;
    if (!strcmp(profile, "rsa")) return 1;
    if (!strcmp(profile, "ec256")) return 2;
    if (!strcmp(profile, "rsa256")) return 3;
    if (!strcmp(profile, "ecchacha")) return 4;
    CHECK(!strcmp(profile, "rsachacha"));
    return 5;
}

static void negotiated(SSL *ssl, const char *fingerprint, const char *expected_protocol) {
    CHECK(SSL_is_init_finished(ssl));
    if (SSL_version(ssl) == TLS1_2_VERSION) {
        CHECK(!strcmp(SSL_get_version(ssl), "TLSv1.2"));
        size_t i = 0;
        for (; i < sizeof(suites12) / sizeof(*suites12); ++i)
            if (!strcmp(SSL_get_cipher_name(ssl), suites12[i])) break;
        CHECK(i < sizeof(suites12) / sizeof(*suites12));
    } else {
        CHECK(SSL_version(ssl) == TLS1_3_VERSION);
        CHECK(!strcmp(SSL_get_version(ssl), "TLSv1.3") && !strcmp(SSL_get_cipher_name(ssl), cipher));
    }
    const unsigned char *protocol;
    unsigned int length;
    SSL_get0_alpn_selected(ssl, &protocol, &length);
    CHECK(length == strlen(expected_protocol) && !memcmp(protocol, expected_protocol, length));
    CHECK(SSL_get_verify_result(ssl) == X509_V_OK);
    X509 *peer = SSL_get1_peer_certificate(ssl);
    CHECK(SSL_get0_peer_certificate(ssl) == peer);
    if (!fingerprint) {
        CHECK(!peer);
        return;
    }
    unsigned char digest[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    CHECK(peer && X509_digest(peer, EVP_sha256(), digest, &size));
    CHECK(size == load(fingerprint, expected, sizeof(expected)) && !memcmp(digest, expected, size));
    X509_free(peer);
    CHECK(SSL_get0_peer_certificate(ssl));
}

static void copy_wire(SSL *from, SSL *to) {
    BIO *output = SSL_get_wbio(from);
    BIO *input = SSL_get_rbio(to);
    unsigned char bytes[4096];
    while (BIO_ctrl_pending(output)) {
        int n = BIO_read(output, bytes, sizeof(bytes));
        CHECK(n > 0 && BIO_write(input, bytes, n) == n);
    }
}

static int wants_io(SSL *ssl, int result) {
    int error = SSL_get_error(ssl, result);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

enum outcome { SUCCESS, WRONG_HOST, MISSING_CLIENT, UNTRUSTED_CLIENT, DEPTH_EXCEEDED, X25519_FIRST };

static void mismatched_key(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx && SSL_CTX_use_certificate_chain_file(ctx, "compat-client.pem"));
    CHECK(!SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM) ||
          !SSL_CTX_check_private_key(ctx));
    CHECK(ERR_get_error());
    ERR_clear_error();
    SSL_CTX_free(ctx);
}

#ifdef BHASH_OPENSSL_SSL_H
static int attempt_override(int ok, X509_STORE_CTX *ctx) {
    if (!ok) {
        callback_error = X509_STORE_CTX_get_error(ctx);
        X509_STORE_CTX_set_error(ctx, X509_V_OK);
    }
    return 1;
}
#endif

static void memory_test(enum authentication auth, int identity, enum outcome expected) {
    SSL *client = endpoint(0, expected == WRONG_HOST ? "wrong.example.test" : host,
                           identity ? REQUIRED : SERVER_ONLY, "compat-ca.pem");
    SSL *server = endpoint(1, NULL, auth, expected == UNTRUSTED_CLIENT ? "compat-other.pem" : "compat-ca.pem");
    if (expected == X25519_FIRST) {
        CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(client), "MLKEM768:*X25519"));
    }
    if (expected == DEPTH_EXCEEDED) {
        SSL_set_verify_depth(server, 0);
        CHECK(SSL_get_verify_depth(server) == 0);
    }
    if (expected == UNTRUSTED_CLIENT) watch_chain(server, -1);
#ifdef BHASH_OPENSSL_SSL_H
    if (expected == WRONG_HOST) {
        callback_error = 0;
        SSL_set_verify(client, SSL_VERIFY_NONE, attempt_override);
    }
#endif
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int connected = 0, accepted = 0;
    for (int i = 0; i < 32 && (!connected || !accepted); i++) {
        int result = SSL_connect(client);
        if (expected == WRONG_HOST && SSL_get_error(client, result) == SSL_ERROR_SSL) {
            CHECK(SSL_get_verify_result(client) != X509_V_OK && ERR_get_error());
#ifdef BHASH_OPENSSL_SSL_H
            CHECK(callback_error == X509_V_ERR_HOSTNAME_MISMATCH);
            CHECK(SSL_get_verify_result(client) == X509_V_ERR_HOSTNAME_MISMATCH);
#endif
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(client, result));
        connected = result == 1;
        copy_wire(client, server);
        result = SSL_accept(server);
        if ((expected == MISSING_CLIENT || expected == UNTRUSTED_CLIENT || expected == DEPTH_EXCEEDED) &&
            SSL_get_error(server, result) == SSL_ERROR_SSL) {
            CHECK(!SSL_is_init_finished(server) && !SSL_get0_peer_certificate(server) && ERR_get_error());
            if (expected == UNTRUSTED_CLIENT) {
                CHECK(SSL_get_verify_result(server) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
                CHECK(callback_error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY && callback_error_depth == 1);
            }
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(server, result));
        accepted = result == 1;
        copy_wire(server, client);
    }
    CHECK(connected && accepted && (expected == SUCCESS || expected == X25519_FIRST));
    negotiated(client, "compat.sha256", "http/1.1");
    negotiated(server, auth != SERVER_ONLY && identity ? "compat-client.sha256" : NULL, "http/1.1");
    unsigned char message[20000], reply[20000];
    memset(message, 42, sizeof(message));
    size_t n;
    CHECK(SSL_write_ex(client, message, sizeof(message), &n) && n == sizeof(message));
    copy_wire(client, server);
    CHECK(SSL_read_ex(server, reply, 1, &n) && n == 1 && SSL_pending(server) > 0);
    size_t used = 1;
    while (used < sizeof(reply)) {
        CHECK(SSL_read_ex(server, reply + used, sizeof(reply) - used, &n) && n);
        used += n;
    }
    CHECK(!memcmp(message, reply, used));
    CHECK(SSL_shutdown(client) == 0 && SSL_get_shutdown(client) == SSL_SENT_SHUTDOWN);
    copy_wire(client, server);
    int read = SSL_read(server, reply, sizeof(reply));
    CHECK(read == 0 && SSL_get_error(server, read) == SSL_ERROR_ZERO_RETURN);
    CHECK(SSL_shutdown(server) == 1);
    copy_wire(server, client);
    CHECK(SSL_shutdown(client) == 1 && SSL_get_shutdown(client) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
    SSL_free(client);
    SSL_free(server);
}

static int select_site(SSL *ssl, int *alert, void *arg) {
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    CHECK(SSL_get_servername_type(ssl) == (name ? TLSEXT_NAMETYPE_host_name : -1));
    CHECK(SSL_get_SSL_CTX(ssl) != arg);
    if (!name) return SSL_TLSEXT_ERR_NOACK;
    if (!strcmp(name, host)) return SSL_TLSEXT_ERR_OK;
    if (!strcmp(name, alternate)) {
        CHECK(SSL_set_SSL_CTX(ssl, arg) == arg && SSL_get_SSL_CTX(ssl) == arg);
        return SSL_TLSEXT_ERR_OK;
    }
    *alert = SSL_AD_UNRECOGNIZED_NAME;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static SSL_CTX *site_context(SSL_CTX *listener) {
    SSL_CTX *site = SSL_CTX_new(TLS_server_method());
    CHECK(site && SSL_CTX_use_certificate_chain_file(site, "compat-site.pem"));
    CHECK(SSL_CTX_use_PrivateKey_file(site, "compat-site.key", SSL_FILETYPE_PEM));
    CHECK(SSL_CTX_check_private_key(site));
    SSL_CTX_set_alpn_select_cb(site, select_protocol, site);
    CHECK(SSL_CTX_set_tlsext_servername_callback(listener, select_site));
    CHECK(SSL_CTX_set_tlsext_servername_arg(listener, site));
    return site;
}

static void sni_memory_test(void) {
    SSL_CTX *listener = SSL_CTX_new(TLS_server_method());
    CHECK(listener && SSL_CTX_set_ciphersuites(listener, cipher));
    SSL_CTX *site = site_context(listener);
    SSL *server = SSL_new(listener);
    SSL *client = endpoint(0, alternate, SERVER_ONLY, "compat-ca.pem");
    CHECK(server && SSL_set_tlsext_host_name(client, alternate));
    SSL_CTX_free(listener);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int result = SSL_connect(client);
    CHECK(wants_io(client, result));
    copy_wire(client, server);
    result = SSL_accept(server);
    CHECK(wants_io(server, result) && SSL_get_SSL_CTX(server) == site);
    SSL_CTX_free(site);
    copy_wire(server, client);
    CHECK(SSL_connect(client) == 1);
    copy_wire(client, server);
    CHECK(SSL_accept(server) == 1);
    CHECK(!strcmp(SSL_get_servername(server, TLSEXT_NAMETYPE_host_name), alternate));
    negotiated(client, "compat-site.sha256", "h2");
    negotiated(server, NULL, "h2");
    SSL_free(client);
    SSL_free(server);
    puts("OpenSSL compatibility SNI context selection and ownership passed");
}

int open_loopback(int port);
int accept_loopback(int listener);
void close_loopback(int fd);
void open_loopback_pair(int *client, int *server);

static void san_client(int port) {
    static const unsigned char ipv4[] = {127, 0, 0, 1};
    static const unsigned char ipv6[] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const char *dns = "MiXeD.api.example.test";
    const char *wildcard = "*.api.example.test";
    const struct {
        const char *host, *ip, *matched;
        const unsigned char *binary;
        size_t length;
        unsigned int flags;
        long expected;
    } cases[] = {
        {dns, NULL, wildcard, NULL, 0, 0, X509_V_OK},
        {"api.example.test", NULL, NULL, NULL, 0, 0, X509_V_ERR_HOSTNAME_MISMATCH},
        {"deep.a.api.example.test", NULL, NULL, NULL, 0, 0, X509_V_ERR_HOSTNAME_MISMATCH},
        {dns, NULL, NULL, NULL, 0, X509_CHECK_FLAG_NO_WILDCARDS, X509_V_ERR_HOSTNAME_MISMATCH},
        {"127.0.0.1", NULL, NULL, NULL, 0, 0, X509_V_OK},
        {"2001:db8::1", NULL, NULL, NULL, 0, 0, X509_V_OK},
        {"192.0.2.7", NULL, NULL, NULL, 0, 0, X509_V_ERR_IP_ADDRESS_MISMATCH},
        {NULL, "2001:DB8::2", NULL, NULL, 0, 0, X509_V_ERR_IP_ADDRESS_MISMATCH},
        {NULL, NULL, NULL, ipv4, sizeof(ipv4), 0, X509_V_OK},
        {NULL, NULL, NULL, ipv6, sizeof(ipv6), 0, X509_V_OK},
        {dns, "127.0.0.1", wildcard, NULL, 0, 0, X509_V_OK},
        {dns, "127.0.0.2", NULL, NULL, 0, 0, X509_V_ERR_IP_ADDRESS_MISMATCH}
    };
    SSL_CTX *ctx = make_context(0, SERVER_ONLY, "compat-ca.pem");
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); i++) {
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl);
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        CHECK(param);
        SSL_set_hostflags(ssl, cases[i].flags | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                          X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        CHECK(X509_VERIFY_PARAM_get_hostflags(param) == (cases[i].flags |
              X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT));
        if (cases[i].host && cases[i].ip) {
            CHECK(X509_VERIFY_PARAM_set1_host(param, cases[i].host, strlen(cases[i].host)));
        } else if (cases[i].host) CHECK(SSL_set1_host(ssl, cases[i].host));
        if (cases[i].ip) CHECK(X509_VERIFY_PARAM_set1_ip_asc(param, cases[i].ip));
        if (cases[i].binary) CHECK(X509_VERIFY_PARAM_set1_ip(param, cases[i].binary, cases[i].length));
        if (cases[i].host == dns) CHECK(SSL_set_tlsext_host_name(ssl, dns));
        else CHECK(!SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));
        int fd = open_loopback(port);
        CHECK(fd >= 0 && SSL_set_fd(ssl, fd));
        int result;
        do { result = SSL_connect(ssl); } while (result < 0 && wants_io(ssl, result));
        CHECK(SSL_get_verify_result(ssl) == cases[i].expected);
        if (cases[i].expected == X509_V_OK) {
            CHECK(result == 1);
            negotiated(ssl, "compat-san.sha256", "http/1.1");
            const char *matched = SSL_get0_peername(ssl);
            CHECK(matched == X509_VERIFY_PARAM_get0_peername(param));
            CHECK(cases[i].matched ? matched && !strcmp(matched, cases[i].matched) : !matched);
            do { result = SSL_shutdown(ssl); } while (result < 0 && wants_io(ssl, result));
            CHECK(result >= 0);
        } else {
            CHECK(result < 0 && SSL_get_error(ssl, result) == SSL_ERROR_SSL);
            CHECK(!SSL_is_init_finished(ssl) && !SSL_get0_peer_certificate(ssl) && ERR_get_error());
            ERR_clear_error();
        }
        SSL_free(ssl);
        close_loopback(fd);
    }
    SSL_CTX_free(ctx);
    puts("OpenSSL compatibility wildcard DNS, IPv4 and IPv6 SAN handshakes passed");
}

static void exchange(SSL *ssl, int fd, int server, const char *protocol, const char *fingerprint) {
    CHECK(fd >= 0 && SSL_set_fd(ssl, fd) && SSL_get_fd(ssl) == fd);
    int result;
    do {
        result = server ? SSL_accept(ssl) : SSL_connect(ssl);
    } while (result < 0 && wants_io(ssl, result));
    if (!protocol) {
        CHECK(result < 0 && SSL_get_error(ssl, result) == SSL_ERROR_SSL && ERR_get_error());
        CHECK(!SSL_is_init_finished(ssl) && !SSL_get0_peer_certificate(ssl));
        ERR_clear_error();
        return;
    }
    CHECK(result == 1);
    negotiated(ssl, fingerprint, protocol);
    const char *request = "GET / HTTP/1.0\r\n\r\n";
    const char *reply = "HTTP/1.0 200 OK\r\n\r\nOpenSSL compatibility\n";
    const char *send = server ? reply : request;
    const char *expected = server ? "GET /" : "HTTP/1.0 200";
    char buf[4096];
    size_t used = 0;
    if (!server) {
        do { result = SSL_write(ssl, send, (int)strlen(send)); } while (wants_io(ssl, result));
        CHECK(result == (int)strlen(send));
    }
    CHECK(SSL_get_rbio(ssl) && SSL_get_rbio(ssl) == SSL_get_wbio(ssl));
    char prefix[3];
    size_t peeked = 0;
    do {
        result = SSL_peek_ex(ssl, prefix, sizeof(prefix), &peeked);
    } while (!result && wants_io(ssl, result));
    CHECK(result && peeked && !memcmp(prefix, expected, peeked));
    CHECK(SSL_pending(ssl) >= (int)peeked);
    while (used < strlen(expected)) {
        result = SSL_read(ssl, buf + used, (int)(sizeof(buf) - used));
        if (wants_io(ssl, result)) continue;
        CHECK(result > 0);
        used += (size_t)result;
    }
    CHECK(!memcmp(buf, expected, strlen(expected)));
    if (server) {
        do { result = SSL_write(ssl, send, (int)strlen(send)); } while (wants_io(ssl, result));
        CHECK(result == (int)strlen(send));
    }
    do { result = SSL_shutdown(ssl); } while (result < 0 && wants_io(ssl, result));
    CHECK(result >= 0);
}

static void network_test(int port, int tls12) {
    // Both Windows peers use tls-chain.pem. Linux sends compat-issuer.pem.
#ifdef _WIN32
    const int includes_root = 1;
#else
    const int includes_root = 0;
#endif
    int fd = open_loopback(port);
    CHECK(fd >= 0);
    if (port) {
        SSL *client = endpoint(0, host, REQUIRED, "compat-ca.pem");
        watch_chain(client, -1);
        exchange(client, fd, 0, "http/1.1", "compat.sha256");
        check_chain(client, 0, includes_root);
        SSL_free(client);
        puts("OpenSSL compatibility mTLS client passed");
    } else {
        SSL_CTX *listener = make_context(1, REQUIRED, "compat-ca.pem");
        if (tls12) {
            CHECK(SSL_CTX_set_min_proto_version(listener, TLS1_2_VERSION));
            CHECK(SSL_CTX_set_max_proto_version(listener, TLS1_3_VERSION));
        }
        SSL_CTX_set_verify(listener, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX *site = site_context(listener);
        CHECK(SSL_CTX_load_verify_locations(site, "compat-ca.pem", NULL));
        set_status_callback(listener, send_status, "compat-server.der.ocsp");
        set_status_callback(site, send_status, "compat-site.der.ocsp");
        const char *names[] = {host, alternate, NULL, "unknown.example.test"};
        const char *protocols[] = {"http/1.1", "h2", "http/1.1", NULL};
        for (size_t i = 0; i < sizeof(names)/sizeof(*names); i++) {
            int socket = accept_loopback(fd);
            SSL *server = SSL_new(listener);
            CHECK(server);
            if (protocols[i]) watch_chain(server, -1);
            exchange(server, socket, 1, protocols[i], "compat-client.sha256");
            if (protocols[i]) {
                CHECK(SSL_version(server) == (tls12 ? TLS1_2_VERSION : TLS1_3_VERSION));
                check_chain(server, 1, includes_root);
            }
            const char *name = SSL_get_servername(server, TLSEXT_NAMETYPE_host_name);
            CHECK(names[i] ? name && !strcmp(name, names[i]) : !name);
            CHECK(SSL_get_SSL_CTX(server) == (i == 1 ? site : listener));
            CHECK(SSL_get_tlsext_status_type(server) == (i < 2 ? TLSEXT_STATUSTYPE_ocsp : -1));
            SSL_free(server);
            close_loopback(socket);
        }
        SSL_CTX_free(site);
        SSL_CTX_free(listener);
        printf("TLS 1.%d OCSP server with OpenSSL passed per-site stapling, absent and rejected SNI\n", tls12 ? 2 : 3);
    }
    close_loopback(fd);
}

static void callback_test(int reject) {
    SSL_CTX *ctx = make_context(0, REQUIRED, "compat-ca.pem");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, inspect_chain);
    CHECK(SSL_CTX_get_verify_callback(ctx) == inspect_chain);
    SSL *client = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(client && SSL_get_verify_callback(client) == inspect_chain && SSL_set1_host(client, host));
    SSL *server = endpoint(1, NULL, REQUIRED, "compat-ca.pem");
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    callback_depth = 2;
    callback_error = 0;
    reject_depth = reject;
    for (int i = 0; i < 16 && !SSL_is_init_finished(server); i++) {
        int result = SSL_connect(client);
        if (reject >= 0 && SSL_get_error(client, result) == SSL_ERROR_SSL) {
            CHECK(SSL_get_verify_result(client) == X509_V_ERR_APPLICATION_VERIFICATION);
            CHECK(callback_depth == reject - 1 && !SSL_is_init_finished(client));
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(client, result));
        copy_wire(client, server);
        result = SSL_accept(server);
        CHECK(result == 1 || wants_io(server, result));
        copy_wire(server, client);
    }
    CHECK(reject < 0 && SSL_is_init_finished(client) && SSL_is_init_finished(server));
    check_chain(client, 0, 0);
    STACK_OF(X509) *retained = X509_chain_up_ref(SSL_get0_verified_chain(client));
    SSL_free(client);
    SSL_free(server);
    CHECK(sk_X509_num(retained) == 3 && X509_get_subject_name(sk_X509_value(retained, 2)));
    sk_X509_pop_free(retained, X509_free);
}

static X509 *fixture_cert(const char *file, int damaged) {
    unsigned char data[8192];
    size_t length = load(file, data, sizeof(data));
    if (damaged) data[length - 1] ^= 1;
    const unsigned char *cursor = data;
    X509 *cert = d2i_X509(NULL, &cursor, (long)length);
    CHECK(cert && cursor == data + length);
    return cert;
}

static void offline_test(int damaged, int revoked) {
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509 *leaf = fixture_cert("compat-leaf.der", 0);
    CHECK(store && ctx && untrusted && X509_STORE_load_file(store, "compat-ca.pem"));
    if (revoked) {
        CHECK(X509_STORE_load_file(store, "compat-server-revoked.crl"));
        CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK));
    }
    CHECK(sk_X509_push(untrusted, fixture_cert("compat-issuer.der", damaged)));
    CHECK(X509_STORE_CTX_init(ctx, store, leaf, untrusted));
    CHECK(X509_STORE_CTX_get0_cert(ctx) == leaf && X509_STORE_CTX_get0_untrusted(ctx) == untrusted);
    CHECK(!X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    CHECK(X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(ctx), host, 0));
    CHECK(X509_verify_cert(ctx) == !(damaged || revoked));
    int error = damaged ? X509_V_ERR_CERT_SIGNATURE_FAILURE : revoked ? X509_V_ERR_CERT_REVOKED : X509_V_OK;
    CHECK(X509_STORE_CTX_get_error(ctx) == error);
    if (damaged) {
        CHECK(X509_STORE_CTX_get_error_depth(ctx) == 1);
        CHECK(X509_STORE_CTX_get_current_cert(ctx) == sk_X509_value(untrusted, 0));
    }
    STACK_OF(X509) *verified = X509_STORE_CTX_get1_chain(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(leaf);
    sk_X509_pop_free(untrusted, X509_free);
    CHECK(sk_X509_num(verified) >= 2 && X509_get_issuer_name(sk_X509_value(verified, 0)));
    sk_X509_pop_free(verified, X509_free);
    ERR_clear_error();
}

static void revocation_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx, int reject_server, long expected) {
    SSL *client = SSL_new(client_ctx);
    SSL *server = SSL_new(server_ctx);
    CHECK(client && server && SSL_set1_host(client, host));
    if (expected == X509_V_ERR_CERT_REVOKED) watch_chain(reject_server ? server : client, -1);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int connected = 0, accepted = 0;
    for (int i = 0; i < 32 && (!connected || !accepted); i++) {
        int result = SSL_connect(client);
        if (!reject_server && expected && SSL_get_error(client, result) == SSL_ERROR_SSL) {
            CHECK(SSL_get_verify_result(client) == expected && ERR_get_error());
            if (expected == X509_V_ERR_CERT_REVOKED) CHECK(callback_error == expected && callback_error_depth == 0);
            CHECK(!SSL_is_init_finished(client));
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(client, result));
        connected = result == 1;
        copy_wire(client, server);
        result = SSL_accept(server);
        if (reject_server && expected && SSL_get_error(server, result) == SSL_ERROR_SSL) {
            CHECK(SSL_get_verify_result(server) == expected && ERR_get_error());
            if (expected == X509_V_ERR_CERT_REVOKED) CHECK(callback_error == expected && callback_error_depth == 0);
            CHECK(!SSL_is_init_finished(server));
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(server, result));
        accepted = result == 1;
        copy_wire(server, client);
    }
    if (expected) fprintf(stderr, "Unexpected acceptance of %s with expected verification result %ld\n",
                          reject_server ? "client" : "server", expected);
    CHECK(connected && accepted && !expected);
    CHECK(SSL_get_verify_result(client) == X509_V_OK && SSL_get_verify_result(server) == X509_V_OK);
    SSL_free(client);
    SSL_free(server);
}

static SSL_CTX *revocation_context(int server, enum authentication auth, int tls12) {
    SSL_CTX *ctx = make_context(server, auth, "compat-ca.pem");
    if (tls12) {
        CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION));
        CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION));
        CHECK(SSL_CTX_set_cipher_list(ctx, suites12[0]));
    }
    return ctx;
}

static void revocation_tests(int tls12) {
    SSL_CTX *client = revocation_context(0, REQUIRED, tls12);
    SSL_CTX *server = revocation_context(1, REQUIRED, tls12);
    SSL_CTX_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(server);
    CHECK(store && X509_STORE_load_file(store, "compat-issuer.crl"));
    CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK));
    revocation_pair(client, server, 0, X509_V_OK);
    CHECK(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(server), X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL));
    revocation_pair(client, server, 1, X509_V_ERR_UNABLE_TO_GET_CRL);
    CHECK(X509_STORE_load_file(store, "compat-root.crl"));
    revocation_pair(client, server, 0, X509_V_OK);
    unsigned char pem[8192];
    size_t size = load("compat-revoked.crl", pem, sizeof(pem));
    BIO *view = BIO_new_mem_buf(pem, (int)size);
    X509_CRL *crl = PEM_read_bio_X509_CRL(view, NULL, NULL, NULL);
    CHECK(crl && X509_STORE_add_crl(store, crl));
    X509_CRL_free(crl);
    BIO_free(view);
    revocation_pair(client, server, 1, X509_V_ERR_CERT_REVOKED);
    SSL_CTX_free(server);
    server = revocation_context(1, SERVER_ONLY, tls12);
    CHECK(SSL_CTX_load_verify_locations(server, "compat-ca.pem", NULL));
    CHECK(SSL_CTX_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    set_status_callback(client, receive_status, "compat-server.der.ocsp");
    set_status_callback(server, send_status, "compat-server.der.ocsp");
    revocation_pair(client, server, 0, X509_V_OK);
    CHECK(X509_STORE_load_file(SSL_CTX_get_cert_store(client), "compat-server-revoked.crl"));
    CHECK(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(client), X509_V_FLAG_CRL_CHECK));
    revocation_pair(client, server, 0, X509_V_ERR_CERT_REVOKED);
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    printf("TLS 1.%d CRL and OCSP checks passed for both TLS roles\n", tls12 ? 2 : 3);
}

#ifdef BHASH_OPENSSL_SSL_H
// The original TLS 1.2 wire messages must remain in the Finished transcript.
static void status12_wire(int omit, int corrupt) {
    SSL_CTX *clients = revocation_context(0, SERVER_ONLY, 1);
    SSL_CTX *servers = revocation_context(1, SERVER_ONLY, 1);
    CHECK(SSL_CTX_load_verify_locations(servers, "compat-ca.pem", NULL));
    set_status_callback(servers, send_status, "compat-server.der.ocsp");
    set_status_callback(clients, receive_status, "compat-server.der.ocsp");
    SSL *client = SSL_new(clients), *server = SSL_new(servers);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
    CHECK(client && server && SSL_set1_host(client, host));
    CHECK(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(wants_io(server, SSL_accept(server)));
    BIO *output = SSL_get_wbio(server), *input = SSL_get_rbio(client);
    unsigned char record[16389];
    int found = 0;
    while (BIO_ctrl_pending(output)) {
        CHECK(BIO_read(output, record, 5) == 5);
        int size = 256 * record[3] + record[4];
        CHECK(size > 0 && size <= (int)sizeof(record) - 5);
        CHECK(BIO_read(output, record + 5, size) == size);
        if (record[0] == 22 && record[5] == 22) {
            CHECK(size > 8 && record[9] == TLSEXT_STATUSTYPE_ocsp);
            found++;
            if (omit) continue;
            if (corrupt) record[12] ^= 1;
            // Pause halfway through the handshake header, between records.
            record[3] = 0;
            record[4] = 2;
            CHECK(BIO_write(input, record, 7) == 7);
            CHECK(wants_io(client, SSL_connect(client)) && !BIO_ctrl_pending(SSL_get_wbio(client)));
            record[3] = (unsigned char)((size - 2) >> 8);
            record[4] = (unsigned char)(size - 2);
            CHECK(BIO_write(input, record, 5) == 5);
            CHECK(BIO_write(input, record + 7, size - 2) == size - 2);
        } else {
            CHECK(BIO_write(input, record, size + 5) == size + 5);
        }
    }
    CHECK(found == 1);
    int result = SSL_connect(client);
    if (omit || corrupt) {
        CHECK(result < 0 && SSL_get_error(client, result) == SSL_ERROR_SSL);
        CHECK(SSL_get_verify_result(client) == X509_V_ERR_OCSP_VERIFY_FAILED && ERR_get_error());
        CHECK(!SSL_is_init_finished(client) && !SSL_get0_peer_certificate(client));
        ERR_clear_error();
    } else {
        CHECK(wants_io(client, result));
        copy_wire(client, server);
        CHECK(SSL_accept(server) == 1);
        copy_wire(server, client);
        CHECK(SSL_connect(client) == 1 && SSL_version(client) == TLS1_2_VERSION);
        CHECK(receive_status(client, "compat-server.der.ocsp"));
    }
    SSL_free(client);
    SSL_free(server);
}

static void strict_status_tests(int tls12) {
    SSL_CTX *client = revocation_context(0, REQUIRED, tls12);
    SSL_CTX *server = revocation_context(1, REQUIRED, tls12);
    SSL_CTX_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    CHECK(bhash_SSL_CTX_require_ocsp_staple(client, 1));
    revocation_pair(client, server, 0, X509_V_ERR_OCSP_VERIFY_NEEDED);
    const char *staples[] = {"compat-server.der.ocsp", "compat-issuer.der.ocsp"};
    if (tls12) {
        CHECK(bhash_SSL_CTX_set_ocsp_staple_files(server, staples, 1));
        revocation_pair(client, server, 0, X509_V_OK);
    }
    CHECK(bhash_SSL_CTX_set_ocsp_staple_files(server, staples, 2));
    const char *files[] = {"compat-client.der.ocsp", "compat-issuer.der.ocsp"};
    CHECK(bhash_SSL_CTX_set_peer_ocsp_files(server, files, 2));
    revocation_pair(client, server, 0, X509_V_OK);
    files[0] = "compat-client-revoked.der.ocsp";
    CHECK(bhash_SSL_CTX_set_peer_ocsp_files(server, files, 2));
    revocation_pair(client, server, 1, X509_V_ERR_CERT_REVOKED);
    if (tls12) {
        CHECK(bhash_SSL_CTX_set_peer_ocsp_files(server, NULL, 0));
        CHECK(bhash_SSL_CTX_set_peer_ocsp_files(client, staples, 2));
        revocation_pair(client, server, 0, X509_V_OK);
        staples[0] = "compat-server-revoked.der.ocsp";
        CHECK(bhash_SSL_CTX_set_peer_ocsp_files(client, staples, 2));
        revocation_pair(client, server, 0, X509_V_ERR_CERT_REVOKED);
    }
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    printf("TLS 1.%d required staples and offline OCSP passed\n", tls12 ? 2 : 3);
}
#endif

static void status_client(int port, const char *mode, int tls12) {
    SSL_CTX *ctx = revocation_context(0, SERVER_ONLY, tls12);
    CHECK(SSL_CTX_get_tlsext_status_type(ctx) == -1);
    CHECK(SSL_CTX_set_tlsext_status_type(ctx, TLSEXT_STATUSTYPE_ocsp));
    CHECK(SSL_CTX_get_tlsext_status_type(ctx) == TLSEXT_STATUSTYPE_ocsp);
    set_status_callback(ctx, receive_status, !strcmp(mode, "absent") ? NULL : "compat-server.der.ocsp");
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl && SSL_set1_host(ssl, host));
    int fd = open_loopback(port);
    CHECK(fd >= 0 && SSL_set_fd(ssl, fd));
    int result;
    do { result = SSL_connect(ssl); } while (result < 0 && wants_io(ssl, result));
    if (!strcmp(mode, "good") || !strcmp(mode, "absent")) {
        CHECK(result == 1 && SSL_version(ssl) == (tls12 ? TLS1_2_VERSION : TLS1_3_VERSION));
        negotiated(ssl, "compat.sha256", "http/1.1");
        CHECK(receive_status(ssl, !strcmp(mode, "absent") ? NULL : "compat-server.der.ocsp"));
        do { result = SSL_shutdown(ssl); } while (result < 0 && wants_io(ssl, result));
        CHECK(result >= 0);
    } else {
        CHECK(result < 0 && SSL_get_error(ssl, result) == SSL_ERROR_SSL && ERR_get_error());
        CHECK(!SSL_is_init_finished(ssl) && !SSL_get0_peer_certificate(ssl));
        CHECK(SSL_get_verify_result(ssl) == (!strcmp(mode, "revoked") ? X509_V_ERR_CERT_REVOKED :
                                             X509_V_ERR_OCSP_VERIFY_FAILED));
        ERR_clear_error();
    }
    SSL_free(ssl);
    close_loopback(fd);
    printf("TLS 1.%d OCSP client with OpenSSL passed %s\n", tls12 ? 2 : 3, mode);
}

static SSL *endpoint12(int server, int suite, const char *name) {
    int rsa = suite & 1;
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION));
    CHECK(SSL_CTX_get_min_proto_version(ctx) == TLS1_2_VERSION);
    CHECK(SSL_CTX_get_max_proto_version(ctx) == TLS1_2_VERSION);
    CHECK(SSL_CTX_set_cipher_list(ctx, suites12[suite]));
    if (server) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, rsa ? "compat-site.pem" : "compat-chain.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, rsa ? "compat-site.key" : "compat-key.pem", SSL_FILETYPE_PEM));
        SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    } else {
        CHECK(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        CHECK(!SSL_CTX_set_alpn_protos(ctx, offers, sizeof(offers)-1));
    }
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl);
    if (!server) {
        if (rsa) CHECK(SSL_set_tlsext_host_name(ssl, alternate));
        else CHECK(SSL_set_tlsext_host_name(ssl, host));
        CHECK(SSL_set1_host(ssl, name));
    }
    return ssl;
}

static void bio_pair_test(void) {
    BIO *a = NULL, *b = NULL;
    CHECK(BIO_new_bio_pair(&a, 5, &b, 9));
    CHECK(BIO_get_write_buf_size(a, 0) == 5 && BIO_ctrl_get_write_guarantee(b) == 9);
    char bytes[12];
    size_t n = 0;
    CHECK(!BIO_read_ex(b, bytes, 3, &n) && !n);
    CHECK(BIO_should_retry(b) && BIO_should_read(b) && !BIO_should_write(b));
    CHECK(BIO_get_retry_flags(b) == (BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY));
    CHECK(BIO_ctrl_get_read_request(a) == 3 && BIO_ctrl_reset_read_request(a));
    CHECK(!BIO_ctrl_get_read_request(a));
    CHECK(BIO_write_ex(a, "abcdef", 6, &n) && n == 5);
    CHECK(BIO_ctrl_pending(b) == 5 && BIO_ctrl_wpending(a) == 5);
    CHECK(!BIO_write_ex(a, "f", 1, &n) && !n);
    CHECK(BIO_should_retry(a) && BIO_should_write(a) && !BIO_should_read(a));
    CHECK(BIO_read(b, bytes, 2) == 2 && !memcmp(bytes, "ab", 2) && !BIO_should_retry(b));
    CHECK(BIO_get_write_guarantee(a) == 2 && BIO_write(a, "fg", 2) == 2);
    CHECK(!BIO_should_retry(a) && BIO_shutdown_wr(a) && !BIO_eof(b));
    CHECK(BIO_read(b, bytes, sizeof(bytes)) == 5 && !memcmp(bytes, "cdefg", 5));
    CHECK(BIO_eof(b) && BIO_read(b, bytes, 1) == 0 && !BIO_should_retry(b));
    CHECK(BIO_write(b, "ok", 2) == 2 && BIO_read(a, bytes, 2) == 2);
    CHECK(BIO_destroy_bio_pair(a) && BIO_eof(b));
    CHECK(BIO_set_write_buf_size(a, 7) && BIO_make_bio_pair(a, b));
    CHECK(BIO_write(a, "hello", 5) == 5 && BIO_reset(a) == 0 && !BIO_pending(b));
    BIO_free(a);
    CHECK(BIO_eof(b));
    BIO_free(b);
}

static void file_bio_test(void) {
    BIO *bio = BIO_new_file("compat-chain.pem", "rb");
    CHECK(bio && BIO_get_close(bio) == BIO_CLOSE);
    X509 *leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    long offset = BIO_tell(bio);
    CHECK(leaf && offset > 0);
    X509 *issuer = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    CHECK(issuer && BIO_tell(bio) > offset);
    char line[64];
    CHECK(BIO_seek(bio, offset) == 0 && BIO_gets(bio, line, sizeof(line)) > 0);
    CHECK(!strncmp(line, "-----BEGIN CERTIFICATE-----", 27));
    CHECK(BIO_reset(bio) == 0 && BIO_tell(bio) == 0);
    X509_free(leaf);
    X509_free(issuer);
    BIO_free(bio);

    FILE *stream = NULL;
#ifdef _WIN32
    CHECK(tmpfile_s(&stream) == 0);
#else
    stream = tmpfile();
#endif
    CHECK(stream);
    bio = BIO_new_fp(stream, BIO_NOCLOSE);
    FILE *borrowed = NULL;
    CHECK(bio && BIO_get_fp(bio, &borrowed) && borrowed == stream);
    CHECK(BIO_puts(bio, "abc") == 3 && BIO_flush(bio) && BIO_reset(bio) == 0);
    CHECK(BIO_read(bio, line, sizeof(line)) == 3 && !memcmp(line, "abc", 3) && BIO_eof(bio));
    BIO_free(bio);
    CHECK(!fseek(stream, 0, SEEK_SET) && fgetc(stream) == 'a');
    fclose(stream);
}

static void error_queue_test(void) {
    const unsigned char invalid[] = {0x30, 0x01, 0x00};
    const unsigned char *cursor = invalid;
    ERR_clear_error();
    CHECK(!d2i_X509(NULL, &cursor, sizeof(invalid)));
    unsigned long first = ERR_peek_error();
    CHECK(first);
    cursor = invalid;
    CHECK(!d2i_X509(NULL, &cursor, sizeof(invalid)));
    const char *file = NULL, *function = NULL, *data = NULL;
    int line = 0, flags = 0;
    unsigned long last = ERR_peek_last_error_all(&file, &line, &function, &data, &flags);
    CHECK(last && last == ERR_peek_last_error() && file && line > 0 && function);
    CHECK(ERR_peek_error_all(NULL, NULL, NULL, NULL, NULL) == first);
    CHECK(ERR_get_error_all(NULL, NULL, NULL, NULL, NULL) == first);
    CHECK(ERR_peek_last_error() == last && ERR_lib_error_string(last));
    char message[256];
    CHECK(ERR_error_string(last, message) == message && message[0]);
    BIO *output = BIO_new(BIO_s_mem());
    CHECK(output);
    ERR_print_errors(output);
    CHECK(BIO_pending(output) > 0 && !ERR_peek_error() && !ERR_peek_last_error());
    BIO_free(output);
}

static void bio_ownership_test(void) {
    SSL *ssl = endpoint(0, host, SERVER_ONLY, "compat-ca.pem");
    BIO *shared = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    CHECK(shared && out && BIO_up_ref(shared));
    SSL_set_bio(ssl, shared, shared);
    CHECK(SSL_get_rbio(ssl) == shared && SSL_get_wbio(ssl) == shared);
    SSL_set_bio(ssl, shared, shared);
    SSL_set0_wbio(ssl, out);
    CHECK(SSL_get_rbio(ssl) == shared && SSL_get_wbio(ssl) == out);
    CHECK(BIO_up_ref(SSL_get_wbio(ssl)));
    SSL_set0_rbio(ssl, BIO_new(BIO_s_mem()));
    CHECK(SSL_get_rbio(ssl) && SSL_get_rbio(ssl) != shared);
    SSL_free(ssl);
    CHECK(BIO_write(shared, "a", 1) == 1 && BIO_write(out, "b", 1) == 1);
    BIO_free(shared);
    BIO_free(out);
}

static void connect_endpoints(SSL *client, SSL *server) {
    time_t deadline = time(NULL) + 5;
    while (!SSL_is_init_finished(client) || !SSL_is_init_finished(server)) {
        CHECK(time(NULL) < deadline);
        if (!SSL_is_init_finished(client)) {
            int result = SSL_connect(client);
            CHECK(result == 1 || wants_io(client, result));
        }
        if (!SSL_is_init_finished(server)) {
            int result = SSL_accept(server);
            CHECK(result == 1 || wants_io(server, result));
        }
    }
}

static void post_auth_test(int offer, int has_cert, int required, int reject) {
    SSL_CTX *clients = make_context(0, has_cert ? REQUIRED : SERVER_ONLY, "compat-ca.pem");
    SSL_CTX *servers = make_context(1, REQUIRED, "compat-ca.pem");
    SSL_CTX_set_post_handshake_auth(clients, 1);
    int mode = SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE;
    if (required) mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    SSL_CTX_set_verify(servers, mode, NULL);
    SSL *client = SSL_new(clients), *server = SSL_new(servers);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
    CHECK(client && server && SSL_set1_host(client, host));
    if (!offer) SSL_set_post_handshake_auth(client, 0);
    watch_chain(server, reject);
    BIO *a = NULL, *b = NULL;
    CHECK(BIO_new_bio_pair(&a, 4096, &b, 4096));
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    CHECK(!SSL_verify_client_post_handshake(server));
    ERR_clear_error();
    connect_endpoints(client, server);
    CHECK(!SSL_get0_peer_certificate(server) && !SSL_get_peer_cert_chain(server) && callback_depth == 2);
    CHECK(!SSL_verify_client_post_handshake(client));
    ERR_clear_error();
    if (!offer) {
        CHECK(!SSL_verify_client_post_handshake(server));
        ERR_clear_error();
    } else {
        CHECK(SSL_verify_client_post_handshake(server));
        CHECK(!SSL_verify_client_post_handshake(server));
        ERR_clear_error();
#ifdef BHASH_OPENSSL_SSL_H
        // Split the request across writes, then withhold the client's Finished.
        unsigned char wire[4096] = {0};
        int partial = has_cert && reject < 0;
        if (partial) {
            CHECK(BIO_write(b, wire, sizeof(wire) - 1) == (int)sizeof(wire) - 1);
            int result = SSL_do_handshake(server);
            CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_WANT_WRITE);
            CHECK(BIO_read(a, wire, sizeof(wire) - 1) == (int)sizeof(wire) - 1);
        }
#endif
        CHECK(SSL_do_handshake(server) == 1);
        CHECK(!SSL_get0_peer_certificate(server) && callback_depth == 2);
        char byte;
        int result = SSL_read(client, &byte, 1);
        CHECK(wants_io(client, result));
#ifdef BHASH_OPENSSL_SSL_H
        if (partial) {
            int size = BIO_read(b, wire, sizeof(wire));
            CHECK(size > 0);
            int offset = 0;
            for (int i = 0; i < 2; ++i) {
                CHECK(size - offset >= 5);
                offset += 5 + (wire[offset + 3] << 8) + wire[offset + 4];
            }
            CHECK(offset < size && BIO_write(a, wire, offset) == offset);
            result = SSL_read(server, &byte, 1);
            CHECK(wants_io(server, result) && callback_depth == -1);
            CHECK(!SSL_get0_peer_certificate(server) && !SSL_get0_verified_chain(server));
            CHECK(BIO_write(a, wire + offset, size - offset) == size - offset);
        }
#endif
        result = SSL_read(server, &byte, 1);
        if ((!has_cert && required) || reject >= 0) {
            CHECK(result <= 0 && SSL_get_error(server, result) == SSL_ERROR_SSL && ERR_peek_error());
            CHECK(!SSL_get0_peer_certificate(server));
            if (reject >= 0) CHECK(SSL_get_verify_result(server) == X509_V_ERR_APPLICATION_VERIFICATION);
            ERR_clear_error();
        } else {
            CHECK(wants_io(server, result));
            CHECK(SSL_get_verify_result(server) == X509_V_OK);
            if (has_cert) check_chain(server, 1, 0);
            else CHECK(!SSL_get0_peer_certificate(server) && callback_depth == 2);
            CHECK(SSL_write(client, "a", 1) == 1 && SSL_read(server, &byte, 1) == 1 && byte == 'a');
        }
    }
    SSL_free(client);
    SSL_free(server);
}

static void socket_io_test(int truncate) {
    SSL *client = endpoint(0, host, SERVER_ONLY, "compat-ca.pem");
    SSL *server = endpoint(1, NULL, SERVER_ONLY, "compat-ca.pem");
    int first, second;
    open_loopback_pair(&first, &second);
    CHECK(SSL_set_fd(client, first) && SSL_set_fd(server, second));
    connect_endpoints(client, server);
    BIO *output = SSL_get_wbio(client);
    CHECK(output == SSL_get_rbio(client) && BIO_up_ref(output));
    unsigned char record[16384] = {0}, received[sizeof(record)];
    time_t deadline = time(NULL) + 5;
    size_t sent = 0, consumed = 0, n = 0;
    int blocked = 0;
    // Stop reading until the send buffer fills, then retry the same record.
    while (blocked != 2 || consumed < sent) {
        CHECK(time(NULL) < deadline && sent < 256);
        if (!blocked || blocked == 1) {
            record[0] = (unsigned char)sent;
            if (SSL_write_ex(client, record, sizeof(record), &n)) {
                CHECK(n == sizeof(record));
                sent++;
                if (blocked) blocked = 2;
            } else {
                CHECK(SSL_get_error(client, 0) == SSL_ERROR_WANT_WRITE && BIO_should_write(output));
                blocked = 1;
            }
        }
        if (!blocked) continue;
        if (!SSL_peek_ex(server, received, 1, &n)) {
            CHECK(SSL_get_error(server, 0) == SSL_ERROR_WANT_READ);
            continue;
        }
        CHECK(n == 1 && received[0] == (unsigned char)consumed);
        CHECK(SSL_read(server, received, 1) == 1 && received[0] == (unsigned char)consumed);
        CHECK(SSL_pending(server) == (int)sizeof(record) - 1);
        CHECK(SSL_read(server, received + 1, sizeof(record) - 1) == (int)sizeof(record) - 1);
        CHECK(!memcmp(received + 1, record + 1, sizeof(record) - 1));
        consumed++;
    }
    CHECK(blocked == 2 && sent == consumed);
    if (truncate) {
        CHECK(!SSL_peek_ex(client, received, 1, &n) && SSL_get_error(client, 0) == SSL_ERROR_WANT_READ);
        CHECK(BIO_write(output, "\x17\x03\x03", 3) == 3);
        close_loopback(first);
        first = -1;
        int result;
        do {
            CHECK(time(NULL) < deadline);
            result = SSL_read(server, received, 1);
        } while (wants_io(server, result));
        CHECK(result <= 0 && SSL_get_error(server, result) == SSL_ERROR_SSL && ERR_peek_error());
        ERR_clear_error();
    } else {
        int a = 0, b = 0;
        while (a != 1 || b != 1) {
            CHECK(time(NULL) < deadline);
            if (a != 1) a = SSL_shutdown(client);
            if (b != 1) b = SSL_shutdown(server);
            CHECK(a >= 0 || wants_io(client, a));
            CHECK(b >= 0 || wants_io(server, b));
        }
        CHECK(SSL_get_shutdown(server) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
    }
    SSL_free(client);
    SSL_free(server);
    CHECK(BIO_get_fd(output, NULL) >= 0);
    BIO_free(output);
    if (first >= 0) close_loopback(first);
    close_loopback(second);
}

static void paired_io_test(int suite, int truncate) {
    int tls12 = suite >= 0;
    SSL *client = tls12 ? endpoint12(0, suite, (suite & 1) ? alternate : host)
                        : endpoint(0, host, SERVER_ONLY, "compat-ca.pem");
    SSL *server = tls12 ? endpoint12(1, suite, NULL) : endpoint(1, NULL, SERVER_ONLY, "compat-ca.pem");
    BIO *a = NULL, *b = NULL;
    CHECK(BIO_new_bio_pair(&a, 4096, &b, 4096));
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    CHECK(SSL_get_rbio(client) == a && SSL_get_wbio(server) == b);
    CHECK(!SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED));
    ERR_clear_error();
    connect_endpoints(client, server);
    CHECK(SSL_get_key_update_type(client) == SSL_KEY_UPDATE_NONE);
    CHECK(!SSL_key_update(client, tls12 ? SSL_KEY_UPDATE_REQUESTED : 2));
    ERR_clear_error();
    unsigned char data[8192], received[sizeof(data)];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i % 251);
    size_t n = 0;
    if (truncate) {
        CHECK(BIO_write(a, "\x17\x03\x03", 3) == 3 && BIO_shutdown_wr(a));
        ERR_clear_error();
        CHECK(!SSL_peek_ex(server, received, 1, &n));
        CHECK(SSL_get_error(server, 0) == SSL_ERROR_SSL && ERR_peek_error());
        CHECK(!(SSL_get_shutdown(server) & SSL_RECEIVED_SHUTDOWN));
        ERR_clear_error();
    } else {
        CHECK(!SSL_write_ex(client, data, sizeof(data), &n));
        CHECK(SSL_get_error(client, 0) == SSL_ERROR_WANT_WRITE && BIO_should_write(a));
        CHECK(!SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED));
        ERR_clear_error();
        CHECK(!SSL_peek_ex(server, received, 7, &n));
        CHECK(SSL_get_error(server, 0) == SSL_ERROR_WANT_READ && BIO_should_read(b));
        CHECK(SSL_pending(server) == 0 && !ERR_peek_error());
        for (int i = 0; i < 8; ++i) {
            if (SSL_write_ex(client, data, sizeof(data), &n)) break;
            CHECK(SSL_get_error(client, 0) == SSL_ERROR_WANT_WRITE);
            CHECK(!SSL_peek_ex(server, received, 7, &n));
            CHECK(SSL_get_error(server, 0) == SSL_ERROR_WANT_READ);
        }
        CHECK(n == sizeof(data));
        CHECK(SSL_peek_ex(server, received, 7, &n) && n == 7 && !memcmp(received, data, n));
        CHECK(SSL_pending(server) == (int)sizeof(data));
        CHECK(SSL_peek(server, received, 3) == 3 && !memcmp(received, data, 3));
        CHECK(SSL_pending(server) == (int)sizeof(data));
        CHECK(SSL_read_ex(server, received, 19, &n) && n == 19);
        CHECK(SSL_pending(server) == (int)sizeof(data) - 19);
        CHECK(SSL_read(server, received + 19, sizeof(received) - 19) == (int)sizeof(received) - 19);
        CHECK(!memcmp(data, received, sizeof(data)) && !SSL_pending(server));
        if (!tls12) {
            // Leave only one byte free so the update spans two transport writes.
            CHECK(BIO_write(a, data, 4095) == 4095);
            CHECK(SSL_key_update(client, SSL_KEY_UPDATE_NOT_REQUESTED));
            int result = SSL_do_handshake(client);
            CHECK(result < 0 && SSL_get_error(client, result) == SSL_ERROR_WANT_WRITE);
            CHECK(BIO_read(b, received, 4095) == 4095 && !memcmp(data, received, 4095));
            CHECK(SSL_do_handshake(client) == 1 && SSL_get_key_update_type(client) == SSL_KEY_UPDATE_NONE);
            CHECK(BIO_pending(b) == 27);
            CHECK(SSL_write(client, "x", 1) == 1 && SSL_read(server, received, 1) == 1 && received[0] == 'x');
        }
        CHECK(SSL_shutdown(client) == 0);
        CHECK(!SSL_peek_ex(server, received, 1, &n) && SSL_get_error(server, 0) == SSL_ERROR_ZERO_RETURN);
        CHECK(SSL_shutdown(server) == 1 && SSL_shutdown(client) == 1);
        CHECK(SSL_get_shutdown(client) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
        CHECK(SSL_get_shutdown(server) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
        CHECK(!ERR_peek_error());
    }
    SSL_free(client);
    SSL_free(server);
}

static void check_group12(SSL *ssl, const char *group) {
    const char *name = SSL_get0_group_name(ssl);
    CHECK(name && !strcmp(name, group));
}

static void network12(int port, int suite, const char *group) {
    int rsa = suite & 1;
    int listener = open_loopback(port);
    int fd = port ? listener : accept_loopback(listener);
    SSL *ssl = endpoint12(!port, suite, rsa ? alternate : host);
    if (!strcmp(group, "P-256")) CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(ssl), group));
    const char *fingerprint = rsa ? "compat-site.sha256" : "compat.sha256";
    exchange(ssl, fd, !port, "http/1.1", port ? fingerprint : NULL);
    CHECK(SSL_version(ssl) == TLS1_2_VERSION && !strcmp(SSL_get_cipher_name(ssl), suites12[suite]));
    check_group12(ssl, group);
    SSL_free(ssl);
    close_loopback(fd);
    if (!port) close_loopback(listener);
    printf("TLS 1.2 %s %s with OpenSSL %s passed\n", group, port ? "client" : "server", suites12[suite]);
}

#ifdef BHASH_OPENSSL_SSL_H
// A TLS 1.2 ChaCha20 record has a five-byte header and a 16-byte tag.
static void chacha12_records(int replay) {
    SSL *client = endpoint12(0, 4, host);
    SSL *server = endpoint12(1, 4, NULL);
    BIO *a = NULL, *b = NULL;
    CHECK(BIO_new_bio_pair(&a, 32768, &b, 32768));
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    connect_endpoints(client, server);

    unsigned char data[16384], record[5 + sizeof(data) + 16], received[sizeof(data)];
    memset(data, 0x5a, sizeof(data));
    CHECK(SSL_write(client, data, sizeof(data)) == (int)sizeof(data));
    CHECK(BIO_pending(b) == (int)sizeof(record));
    CHECK(BIO_read(b, record, sizeof(record)) == (int)sizeof(record));
    CHECK(!memcmp(record, "\x17\x03\x03\x40\x10", 5));
    if (replay) {
        CHECK(BIO_write(a, record, sizeof(record)) == (int)sizeof(record));
        CHECK(SSL_read(server, received, sizeof(received)) == (int)sizeof(received));
        CHECK(!memcmp(data, received, sizeof(data)));
    } else {
        record[sizeof(record) - 1] ^= 1;
    }
    CHECK(BIO_write(a, record, sizeof(record)) == (int)sizeof(record));
    int result = SSL_read(server, received, sizeof(received));
    CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL && !SSL_pending(server));
    ERR_clear_error();
    SSL_free(client);
    SSL_free(server);
}

static SSL *mtls12_endpoint(int server, enum authentication auth, int suite, int range) {
    int rsa = suite & 1;
    SSL_CTX *ctx = make_context(server, auth, "compat-ca.pem");
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, range ? TLS1_3_VERSION : TLS1_2_VERSION));
    CHECK(SSL_CTX_set_cipher_list(ctx, suites12[suite & ~1]));
    if (!server && rsa) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-rsa-client.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-rsa-client.key", SSL_FILETYPE_PEM));
        CHECK(SSL_CTX_check_private_key(ctx));
    }
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl);
    if (!server) {
        CHECK(SSL_set1_host(ssl, host) && SSL_set_tlsext_host_name(ssl, host));
    } else if (auth == REQUIRED) {
        SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    return ssl;
}

static void mtls12_network(int port, const char *profile, const char *group) {
    int suite = tls12_profile(profile);
    int rsa = suite & 1;
    SSL *ssl = mtls12_endpoint(!port, REQUIRED, suite, 0);
    if (!strcmp(group, "P-256")) CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(ssl), group));
    watch_chain(ssl, -1);
    int listener = open_loopback(port);
    int fd = port ? listener : accept_loopback(listener);
    const char *fingerprint = port ? "compat.sha256" : rsa ? "compat-rsa-client.sha256" : "compat-client.sha256";
    exchange(ssl, fd, !port, "http/1.1", fingerprint);
    CHECK(SSL_version(ssl) == TLS1_2_VERSION && !strcmp(SSL_get_cipher_name(ssl), suites12[suite & ~1]));
    check_group12(ssl, group);
#ifdef _WIN32
    check_chain(ssl, !port, port != 0);
#else
    check_chain(ssl, !port, 0);
#endif
    SSL_free(ssl);
    close_loopback(fd);
    if (!port) close_loopback(listener);
    printf("TLS 1.2 %s mTLS %s with OpenSSL %s and %s client certificate passed\n",
           group, port ? "client" : "server", suites12[suite & ~1], rsa ? "RSA" : "P-256");
}

static void mtls12_memory(enum authentication auth, int identity, int range, int reject, int untrusted) {
    SSL *client = mtls12_endpoint(0, identity ? REQUIRED : SERVER_ONLY, 0, 0);
    SSL *server = mtls12_endpoint(1, auth, 0, range);
    if (untrusted) CHECK(SSL_CTX_load_verify_locations(SSL_get_SSL_CTX(server), "compat-other.pem", NULL));
    if (auth != SERVER_ONLY) watch_chain(server, reject);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(wants_io(server, SSL_accept(server)));
    copy_wire(server, client);
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    int result = SSL_accept(server);
    if ((auth == REQUIRED && !identity) || reject >= 0 || untrusted) {
        CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL);
        CHECK(!SSL_is_init_finished(server) && !SSL_get0_peer_certificate(server));
        CHECK(!SSL_get0_verified_chain(server) && ERR_get_error());
        if (reject >= 0) CHECK(SSL_get_verify_result(server) == X509_V_ERR_APPLICATION_VERIFICATION);
        if (untrusted) CHECK(SSL_get_verify_result(server) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        ERR_clear_error();
    } else {
        CHECK(result == 1);
        copy_wire(server, client);
        CHECK(SSL_connect(client) == 1);
        CHECK(SSL_version(server) == TLS1_2_VERSION && SSL_version(client) == TLS1_2_VERSION);
        int authenticated = identity && auth != SERVER_ONLY;
        negotiated(server, authenticated ? "compat-client.sha256" : NULL, "http/1.1");
        if (authenticated) check_chain(server, 1, 0);
        else CHECK(!SSL_get_peer_cert_chain(server) && !SSL_get0_verified_chain(server));
    }
    SSL_free(client);
    SSL_free(server);
}

static void mtls12_proof(int omit) {
    SSL *client = mtls12_endpoint(0, REQUIRED, 0, 0);
    SSL *server = mtls12_endpoint(1, REQUIRED, 0, 0);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(wants_io(server, SSL_accept(server)));
    copy_wire(server, client);
    CHECK(wants_io(client, SSL_connect(client)));
    unsigned char record[4096];
    BIO *output = SSL_get_wbio(client), *input = SSL_get_rbio(server);
    int found = 0;
    while (BIO_ctrl_pending(output)) {
        CHECK(BIO_read(output, record, 5) == 5);
        int size = 256 * record[3] + record[4];
        CHECK(size > 0 && size <= (int)sizeof(record) - 5);
        CHECK(BIO_read(output, record + 5, size) == size);
        if (record[0] == 22 && record[5] == 15) {
            found++;
            if (omit) continue;
            record[4 + size] ^= 1;
        }
        CHECK(BIO_write(input, record, size + 5) == size + 5);
    }
    CHECK(found == 1);
    int result = SSL_accept(server);
    CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL);
    CHECK(!SSL_get0_peer_certificate(server) && !SSL_is_init_finished(server));
    CHECK(BIO_read(SSL_get_wbio(server), record, 7) == 7);
    CHECK(record[0] == 21 && record[5] == 2 && record[6] == (omit ? 10 : 51));
    ERR_clear_error();
    SSL_free(client);
    SSL_free(server);
}

static SSL_CTX *range_context(void) {
    SSL_CTX *ctx = make_context(1, SERVER_ONLY, NULL);
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set1_groups_list(ctx, "P-256:X25519"));
    CHECK(SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
                                       "ECDHE-ECDSA-CHACHA20-POLY1305"));
    CHECK(!SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:TLS_AES_256_GCM_SHA384"));
    ERR_clear_error();
    return ctx;
}

static void tls12_group_pair(const char *client_groups, const char *server_groups, const char *expected) {
    SSL *client = endpoint12(0, 1, alternate);
    SSL *server = endpoint12(1, 1, NULL);
    CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(client), client_groups));
    CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(server), server_groups));
    BIO *a = NULL, *b = NULL;
    CHECK(BIO_new_bio_pair(&a, 4096, &b, 4096));
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    if (expected) {
        connect_endpoints(client, server);
        check_group12(client, expected);
        check_group12(server, expected);
    } else {
        CHECK(wants_io(client, SSL_connect(client)));
        int result = SSL_accept(server);
        CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL);
        CHECK(!SSL_get0_group_name(server) && !SSL_is_init_finished(server));
        ERR_clear_error();
    }
    SSL_free(client);
    SSL_free(server);
}

static void tls12_bad_point(int compressed) {
    SSL *client = endpoint12(0, 0, host);
    SSL *server = endpoint12(1, 0, NULL);
    CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(client), "P-256"));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(wants_io(server, SSL_accept(server)));
    copy_wire(server, client);
    CHECK(wants_io(client, SSL_connect(client)));
    unsigned char record[75];
    CHECK(BIO_read(SSL_get_wbio(client), record, sizeof(record)) == sizeof(record));
    CHECK(!memcmp(record, "\x16\x03\x03\x00\x46\x10\x00\x00\x42\x41\x04", 11));
    if (compressed) record[10] = 2;
    else memset(record + 11, 0, 64);
    CHECK(BIO_write(SSL_get_rbio(server), record, sizeof(record)) == sizeof(record));
    int result = SSL_accept(server);
    CHECK(result < 0 && SSL_get_error(server, result) == SSL_ERROR_SSL && !SSL_is_init_finished(server));
    ERR_clear_error();
    SSL_free(client);
    SSL_free(server);
}

static void range_network(void) {
    SSL_CTX *ctx = range_context();
    int listener = open_loopback(0);
    CHECK(listener >= 0);
    const int versions[] = {TLS1_2_VERSION, 0, TLS1_3_VERSION, TLS1_3_VERSION};
    for (size_t i = 0; i < sizeof(versions)/sizeof(*versions); ++i) {
        int fd = accept_loopback(listener);
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl);
        exchange(ssl, fd, 1, versions[i] ? "http/1.1" : NULL, NULL);
        CHECK(SSL_version(ssl) == versions[i]);
        if (versions[i] == TLS1_2_VERSION) {
            CHECK(!strcmp(SSL_get_cipher_name(ssl), suites12[4]));
            check_group12(ssl, "P-256");
        }
        if (versions[i]) {
            const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
            CHECK(name && !strcmp(name, host));
        }
        SSL_free(ssl);
        close_loopback(fd);
    }
    close_loopback(listener);
    SSL_CTX_free(ctx);
    puts("TLS version range on one listener passed with OpenSSL TLS 1.2 P-256 ChaCha20-Poly1305, incompatible, TLS 1.3 and dual-version clients");
}

static void fragmented_hello(int version, int preset) {
    SSL_CTX *ctx = range_context();
    SSL *server = SSL_new(ctx);
    SSL_CTX_free(ctx);
    SSL *client = version == TLS1_2_VERSION ? endpoint12(0, 0, host) : endpoint(0, host, SERVER_ONLY, "compat-ca.pem");
    CHECK(server);
    if (preset) {
        CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(client), "DEFAULT"));
        CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(server), "DEFAULT"));
    }
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    unsigned char hello[4096], first[7];
    int length = BIO_read(SSL_get_wbio(client), hello, sizeof(hello));
    CHECK(length > 7 && hello[0] == 22 && length == 5 + 256 * hello[3] + hello[4]);
    if (preset) CHECK(length > 1280);
    // Split the handshake header across records and pause before the second record.
    memcpy(first, hello, sizeof(first));
    first[3] = 0;
    first[4] = 2;
    BIO *input = SSL_get_rbio(server);
    CHECK(BIO_write(input, first, sizeof(first)) == sizeof(first));
    CHECK(wants_io(server, SSL_accept(server)) && !BIO_ctrl_pending(SSL_get_wbio(server)));
    hello[3] = (unsigned char)((length - 7) >> 8);
    hello[4] = (unsigned char)(length - 7);
    CHECK(BIO_write(input, hello, 5) == 5 && BIO_write(input, hello + 7, length - 7) == length - 7);
    CHECK(wants_io(server, SSL_accept(server)));
    unsigned char reply[4096];
    int n = BIO_read(SSL_get_wbio(server), reply, sizeof(reply));
    CHECK(n >= 43 && reply[0] == 22 && reply[5] == 2);
    if (version == TLS1_2_VERSION) CHECK(!memcmp(reply + 35, "DOWNGRD\x01", 8));
    CHECK(BIO_write(SSL_get_rbio(client), reply, n) == n);
    copy_wire(server, client);
    for (int i = 0; i < 16 && !SSL_is_init_finished(client); ++i) {
        int result = SSL_connect(client);
        CHECK(result == 1 || wants_io(client, result));
        copy_wire(client, server);
        result = SSL_accept(server);
        CHECK(result == 1 || wants_io(server, result));
        copy_wire(server, client);
    }
    CHECK(SSL_version(client) == version && SSL_version(server) == version);
    if (preset) {
        CHECK(!strcmp(SSL_get0_group_name(client), "X25519MLKEM768"));
        CHECK(!strcmp(SSL_get0_group_name(server), "X25519MLKEM768"));
    }
    SSL_free(client);
    SSL_free(server);
}

static void range_rejections(void) {
    SSL_CTX *ctx = range_context();
    // Advertise only an unsupported version, then an invalid vector length.
    unsigned char hello[] = {
        22, 3, 1, 0, 54, 1, 0, 0, 50, 3, 3,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0, 0,2, 0xC0,0x2B, 1,0, 0,7, 0,0x2B,0,3, 2,3,2
    };
    for (int i = 0; i < 2; ++i) {
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl);
        SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        CHECK(BIO_write(SSL_get_rbio(ssl), hello, sizeof(hello)) == sizeof(hello));
        int result = SSL_accept(ssl);
        CHECK(result < 0 && SSL_get_error(ssl, result) == SSL_ERROR_SSL && !SSL_version(ssl));
        unsigned char alert[7];
        CHECK(BIO_read(SSL_get_wbio(ssl), alert, sizeof(alert)) == sizeof(alert));
        CHECK(alert[0] == 21 && alert[5] == 2 && alert[6] == (i ? 50 : 70));
        ERR_clear_error();
        SSL_free(ssl);
        hello[sizeof(hello) - 3] = 1;
    }
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION));
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl);
    SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int result = SSL_accept(ssl);
    CHECK(result < 0 && SSL_get_error(ssl, result) == SSL_ERROR_SSL);
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}
#endif

static void memory12(int rsa, int wrong_host) {
    SSL *client = endpoint12(0, rsa, wrong_host ? "wrong.example.test" : rsa ? alternate : host);
    SSL *server = endpoint12(1, rsa, NULL);
    if (!rsa) watch_chain(client, -1);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    for (int i = 0; i < 16 && !SSL_is_init_finished(client); i++) {
        int result = SSL_connect(client);
        if (wrong_host && result < 0 && SSL_get_error(client, result) == SSL_ERROR_SSL) {
            CHECK(SSL_get_verify_result(client) != X509_V_OK && !SSL_get0_peer_certificate(client));
            CHECK(callback_error == X509_V_ERR_HOSTNAME_MISMATCH && callback_error_depth == 0);
            ERR_clear_error();
            SSL_free(client);
            SSL_free(server);
            return;
        }
        CHECK(result == 1 || wants_io(client, result));
        copy_wire(client, server);
        result = SSL_accept(server);
        CHECK(result == 1 || wants_io(server, result));
        copy_wire(server, client);
    }
    CHECK(!wrong_host && SSL_version(client) == TLS1_2_VERSION && SSL_version(server) == TLS1_2_VERSION);
    if (!rsa) check_chain(client, 0, 0);
    negotiated(client, rsa ? "compat-site.sha256" : "compat.sha256", "http/1.1");
    negotiated(server, NULL, "http/1.1");
    CHECK(SSL_write(client, "hello", 5) == 5);
    copy_wire(client, server);
    char data[5];
    CHECK(SSL_read(server, data, 1) == 1 && SSL_pending(server) == 4);
    CHECK(SSL_write(server, "ok", 2) == 2);
    CHECK(SSL_read(server, data + 1, 4) == 4 && !memcmp(data, "hello", 5));
    copy_wire(server, client);
    CHECK(SSL_read(client, data, 5) == 2 && !memcmp(data, "ok", 2));
    CHECK(SSL_shutdown(client) == 0);
    copy_wire(client, server);
    CHECK(SSL_read(server, data, 5) == 0 && SSL_get_error(server, 0) == SSL_ERROR_ZERO_RETURN);
    CHECK(SSL_shutdown(server) == 1);
    copy_wire(server, client);
    CHECK(SSL_shutdown(client) == 1);
    SSL_free(client);
    SSL_free(server);
}

#ifdef BHASH_OPENSSL_SSL_H
static void group_list_checks(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx && SSL_CTX_set1_groups_list(ctx, "*MLKEM512:*X25519/MLKEM768"));
    const char *invalid[] = {"", ":", "X25519:", ":X25519", "X25519::MLKEM512",
        "X25519:X25519", "P-256:secp256r1", "MLKEM512:unknown", "*X25519:*MLKEM512:*MLKEM768:*MLKEM1024:*X25519MLKEM768",
        "X25519/", "/X25519", "MLKEM512//X25519", "X25519:/MLKEM512", "*", "MLKEM"};
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
        CHECK(!SSL_CTX_set1_groups_list(ctx, invalid[i]));
        ERR_clear_error();
    }
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl && !SSL_get0_group_name(ssl));
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    SSL *client = endpoint(0, host, SERVER_ONLY, "compat-ca.pem");
    SSL *server = endpoint(1, NULL, SERVER_ONLY, "compat-ca.pem");
    CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(client), "MLKEM512:MLKEM768"));
    CHECK(SSL_CTX_set1_groups_list(SSL_get_SSL_CTX(server), "X25519:MLKEM1024"));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int result = SSL_connect(client);
    CHECK(wants_io(client, result));
    copy_wire(client, server);
    result = SSL_accept(server);
    CHECK(SSL_get_error(server, result) == SSL_ERROR_SSL && !SSL_get0_group_name(server));
    ERR_clear_error();
    SSL_free(client);
    SSL_free(server);
    puts("TLS 1.3 group list validation and no shared group tests passed");
}
#endif

enum kem_mode { SINGLE_GROUP, DEFERRED_SHARE, GROUP_LIST, MULTIPLE_SHARES, TUPLE_SELECTION, DEFAULT_GROUPS };

static void kem_network(int port, const char *group, enum kem_mode mode) {
    SSL_CTX *ctx = make_context(!port, SERVER_ONLY, "compat-ca.pem");
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    char groups[128];
    if (mode == DEFAULT_GROUPS) {
        // Restrict the server to X25519 for the classical fallback case.
        snprintf(groups, sizeof(groups), "%s", port || strcmp(group, "X25519") ? "DEFAULT" : group);
    } else if (mode == MULTIPLE_SHARES) {
        const char *other = !strcmp(group, "MLKEM512") ? "MLKEM1024" : "MLKEM512";
        if (!strcmp(group, "X25519")) {
            snprintf(groups, sizeof(groups), "%s", port ? "*MLKEM512:*X25519" : "X25519:MLKEM512");
        } else if (port && !strcmp(group, "MLKEM768")) {
            snprintf(groups, sizeof(groups), "%s", "*X25519:*MLKEM512:*X25519MLKEM768:*MLKEM768");
        } else if (port) {
            snprintf(groups, sizeof(groups), "*X25519:*%s:*%s", other, group);
        } else {
            snprintf(groups, sizeof(groups), "%s:X25519:%s", group, other);
        }
    } else if (mode == TUPLE_SELECTION) {
        snprintf(groups, sizeof(groups), "%s", port ? "*X25519:*MLKEM768" : "MLKEM1024:MLKEM768:X25519/MLKEM512");
    } else if (mode == GROUP_LIST) {
        const char *other = !strcmp(group, "MLKEM512") ? "MLKEM1024" : "MLKEM512";
        if (!strcmp(group, "X25519")) {
            snprintf(groups, sizeof(groups), "%s", port ? "MLKEM512:X25519" : "X25519:MLKEM512");
        } else {
            snprintf(groups, sizeof(groups), port ? "%s:X25519:%s" : "%s:%s:X25519",
                     port ? other : group, port ? group : other);
        }
    } else {
        snprintf(groups, sizeof(groups), "%s%s", port && mode == DEFERRED_SHARE ? "X25519:" : "", group);
    }
    CHECK(SSL_CTX_set1_groups_list(ctx, groups));
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl);
    if (port) {
        CHECK(SSL_set_tlsext_host_name(ssl, host));
        CHECK(SSL_set1_host(ssl, host));
    }
    int listener = open_loopback(port);
    int fd = port ? listener : accept_loopback(listener);
    exchange(ssl, fd, !port, "http/1.1", port ? "compat.sha256" : NULL);
    CHECK(SSL_version(ssl) == TLS1_3_VERSION);
#ifdef BHASH_OPENSSL_SSL_H
    CHECK(SSL_get0_group_name(ssl) && !strcmp(SSL_get0_group_name(ssl), group));
#endif
    SSL_free(ssl);
    close_loopback(fd);
    if (!port) close_loopback(listener);
    const char *description = mode == DEFAULT_GROUPS ? " DEFAULT preset" :
        mode == MULTIPLE_SHARES ? " multiple shares" :
        mode == TUPLE_SELECTION ? " tuple selection" : mode == GROUP_LIST ? " group list" :
        mode == DEFERRED_SHARE ? " HelloRetryRequest" : "";
    printf("TLS 1.3 %s %s%s with OpenSSL passed\n", group, port ? "client" : "server", description);
}

static SSL_CTX *mldsa_context(int server, const char *profile) {
    SSL_CTX *ctx = make_context(server, REQUIRED, "compat-ca.pem");
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    char path[64];
    snprintf(path, sizeof(path), "%s-%s-chain.pem", profile, server ? "server" : "client");
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, path));
    snprintf(path, sizeof(path), "%s-%s.key", profile, server ? "server" : "client");
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM));
    CHECK(SSL_CTX_check_private_key(ctx));
    if (server) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    return ctx;
}

#ifdef BHASH_OPENSSL_SSL_H
static SSL_CTX *curve_context(int server, int version, int mixed) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, version) && SSL_CTX_set_max_proto_version(ctx, version));
    if (version == TLS1_2_VERSION) CHECK(SSL_CTX_set_cipher_list(ctx, suites12[0]));
    else CHECK(SSL_CTX_set_ciphersuites(ctx, cipher));
    CHECK(SSL_CTX_load_verify_locations(ctx, "root.pem", NULL));
    const char *chain = server ? (mixed ? "mixed-chain.pem" : "p384-server-chain.pem") : "p384-client-chain.pem";
    const char *key = server ? (mixed ? "server.key" : "p384-server.key") : "p384-client.key";
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, chain));
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM));
    CHECK(SSL_CTX_check_private_key(ctx));
    if (server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        CHECK(!SSL_CTX_set_alpn_protos(ctx, offers, sizeof(offers)-1));
    }
    return ctx;
}

static void curve_network(int port, int version, int mixed) {
    SSL_CTX *ctx = curve_context(!port, version, mixed);
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl);
    if (port) CHECK(SSL_set_tlsext_host_name(ssl, host) && SSL_set1_host(ssl, host));
    int listener = open_loopback(port);
    int fd = port ? listener : accept_loopback(listener);
    const char *fingerprint = port ? (mixed ? "mixed.sha256" : "p384-server.sha256") : "p384-client.sha256";
    exchange(ssl, fd, !port, "http/1.1", fingerprint);
    CHECK(SSL_version(ssl) == version && SSL_get0_verified_chain(ssl));
    CHECK(SSL_get0_group_name(ssl) && !strcmp(SSL_get0_group_name(ssl), "X25519"));
    SSL_free(ssl);
    close_loopback(fd);
    if (!port) close_loopback(listener);
    printf("TLS 1.%d %s mutual authentication as %s with OpenSSL passed\n", version == TLS1_2_VERSION ? 2 : 3,
           mixed ? "P-256 leaf with P-384 issuer and P-384 client" : "P-384/SHA-384", port ? "client" : "server");
}

static void curve_checks(void) {
    SSL_CTX *ctx = curve_context(1, TLS1_3_VERSION, 0);
    CHECK(!SSL_CTX_use_PrivateKey_file(ctx, "p384-client.key", SSL_FILETYPE_PEM) || !SSL_CTX_check_private_key(ctx));
    ERR_clear_error();
    SSL_CTX_free(ctx);
    ctx = curve_context(0, TLS1_2_VERSION, 0);
    CHECK(!SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) || !SSL_CTX_check_private_key(ctx));
    ERR_clear_error();
    SSL_CTX_free(ctx);
    puts("P-384 wrong-key and wrong-curve checks passed");
}

#endif

static void mldsa_network(int port, const char *profile) {
    SSL_CTX *ctx = mldsa_context(!port, profile);
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl);
    if (port) {
        CHECK(SSL_set_tlsext_host_name(ssl, host));
        CHECK(SSL_set1_host(ssl, host));
    }
    int listener = open_loopback(port);
    int fd = port ? listener : accept_loopback(listener);
    char fingerprint[64];
    snprintf(fingerprint, sizeof(fingerprint), "%s-%s.sha256", profile, port ? "server" : "client");
    exchange(ssl, fd, !port, "http/1.1", fingerprint);
    CHECK(SSL_version(ssl) == TLS1_3_VERSION);
    SSL_free(ssl);
    close_loopback(fd);
    if (!port) close_loopback(listener);
    printf("TLS 1.3 ML-DSA-%s mutual authentication as %s with OpenSSL passed\n", profile + 5, port ? "client" : "server");
}

static void mldsa_test(const char *profile) {
    SSL_CTX *ctx = mldsa_context(1, profile);
    char path[64];
    snprintf(path, sizeof(path), "%s-client.key", profile);
    CHECK(!SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM) ||
          !SSL_CTX_check_private_key(ctx));
    ERR_clear_error();
    SSL_CTX_free(ctx);
#ifdef BHASH_OPENSSL_SSL_H
    unsigned char pem[8192];
    snprintf(path, sizeof(path), "%s-server.key", profile);
    size_t size = load(path, pem, sizeof(pem));
    BIO *view = BIO_new_mem_buf(pem, (int)size);
    EVP_PKEY *key = PEM_read_bio_PrivateKey(view, NULL, NULL, NULL);
    int expected = EVP_PKEY_ML_DSA_65;
    if (!strcmp(profile, "mldsa44")) expected = EVP_PKEY_ML_DSA_44;
    if (!strcmp(profile, "mldsa87")) expected = EVP_PKEY_ML_DSA_87;
    CHECK(key && EVP_PKEY_id(key) == expected);
    EVP_PKEY_free(key);
    BIO_free(view);
#endif
}
#ifdef BHASH_OPENSSL_SSL_H
static const char *const ticket_suites[] = {
    "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"
};

static SSL_CTX *ticket_context(int server, const char *group, const char *suite) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_ciphersuites(ctx, suite));
    CHECK(SSL_CTX_set1_groups_list(ctx, group));
    if (server) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-chain.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM));
        CHECK(!SSL_CTX_set_max_early_data(ctx, 65537));
        ERR_clear_error();
        CHECK(SSL_CTX_set_max_early_data(ctx, 1024) && SSL_CTX_get_max_early_data(ctx) == 1024);
    } else {
        CHECK(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    return ctx;
}

static SSL *ticket_client(SSL_CTX *ctx, SSL_SESSION *session) {
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl && SSL_set1_host(ssl, host) && SSL_set_tlsext_host_name(ssl, host));
    if (session) {
        CHECK(SSL_set_session(ssl, session) && SSL_get0_session(ssl) == session);
        SSL_SESSION_free(session);
    }
    return ssl;
}

static SSL_SESSION *take_ticket(SSL *ssl, uint32_t limit) {
    SSL_SESSION *session = SSL_get1_session(ssl);
    CHECK(session && SSL_SESSION_is_resumable(session));
    CHECK(SSL_SESSION_get_protocol_version(session) == TLS1_3_VERSION);
    CHECK(SSL_SESSION_get_max_early_data(session) == limit);
    CHECK(SSL_SESSION_get0_peer(session) == SSL_get0_peer_certificate(ssl));
    return session;
}

static void send_early(SSL *ssl, const char *data, size_t length) {
    size_t written;
    int result;
    do { result = SSL_write_early_data(ssl, data, length, &written); } while (wants_io(ssl, result));
    CHECK(result && written == length);
    CHECK(!SSL_SESSION_is_resumable(SSL_get_session(ssl)));
}

static int client_events, server_events, removals, lookup_events;
static SSL_SESSION *retained;
static int notify_client(SSL *ssl, SSL_SESSION *session) {
    CHECK(SSL_get_session(ssl) == session && SSL_SESSION_is_resumable(session));
    CHECK(SSL_SESSION_get0_peer(session) == SSL_get0_peer_certificate(ssl));
    client_events++;
    return 0;
}

static int notify_server(SSL *ssl, SSL_SESSION *session) {
    CHECK(SSL_get_session(ssl) == session && SSL_SESSION_is_resumable(session));
    CHECK(SSL_SESSION_get_max_early_data(session) == 1024);
    server_events++;
    SSL_SESSION_free(retained);
    retained = session;
    return 1;
}

static void removed(SSL_CTX *ctx, SSL_SESSION *session) {
    CHECK(!SSL_SESSION_is_resumable(session));
    CHECK(SSL_CTX_sess_number(ctx) == 0);
    removals++;
}

static SSL_SESSION *unexpected_lookup(SSL *ssl, const unsigned char *id, int length, int *copy) {
    (void)ssl;
    (void)id;
    (void)length;
    (void)copy;
    lookup_events++;
    return NULL;
}

static SSL_CTX *session12_context(int server, int suite, int range) {
    int rsa = suite & 1;
    SSL_CTX *ctx = revocation_context(server, SERVER_ONLY, 1);
    if (range) CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_cipher_list(ctx, suites12[suite]));
    if (server && rsa) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-site.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-site.key", SSL_FILETYPE_PEM));
        CHECK(SSL_CTX_check_private_key(ctx));
    }
    return ctx;
}

static SSL *session12_client(SSL_CTX *ctx, SSL_SESSION *session, const char *name) {
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl && SSL_set1_host(ssl, name) && SSL_set_tlsext_host_name(ssl, name));
    if (session) CHECK(SSL_set_session(ssl, session));
    return ssl;
}

static void check_session12(SSL *ssl, int resumed, int tickets) {
    CHECK(SSL_version(ssl) == TLS1_2_VERSION && SSL_session_reused(ssl) == resumed);
    SSL_SESSION *session = SSL_get_session(ssl);
    CHECK(session && SSL_SESSION_is_resumable(session));
    CHECK(SSL_SESSION_get_protocol_version(session) == TLS1_2_VERSION);
    CHECK(!SSL_SESSION_get_max_early_data(session));
    const unsigned char *ticket = NULL;
    size_t ticket_length = 0;
    SSL_SESSION_get0_ticket(session, &ticket, &ticket_length);
    CHECK(SSL_SESSION_has_ticket(session) == tickets);
    CHECK(tickets ? ticket && ticket_length > 0 : !ticket && !ticket_length);
    unsigned int size = 0;
    CHECK(SSL_SESSION_get_id(session, &size) && size > 0 && size <= 32);
    const unsigned char *protocol;
    size_t length;
    SSL_SESSION_get0_alpn_selected(session, &protocol, &length);
    CHECK(length == 8 && !memcmp(protocol, "http/1.1", length));
}

static void session12_network(int port, int suite, int tickets, const char *group) {
    int rsa = suite & 1;
    int server = !port;
    SSL_CTX *ctx = session12_context(server, suite, server && rsa);
    if (!strcmp(group, "P-256"))
        CHECK(SSL_CTX_set1_groups_list(ctx, server && rsa ? "P-256:X25519" : group));
    if (!tickets) CHECK(SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET);
    int listener = server ? open_loopback(0) : -1;
    SSL_SESSION *session = NULL;
    for (int round = 0; round < 3; ++round) {
        int fd = server ? accept_loopback(listener) : open_loopback(port);
        SSL *ssl = server ? SSL_new(ctx) : session12_client(ctx, session, rsa ? alternate : host);
        CHECK(ssl);
        const char *fingerprint = rsa ? "compat-site.sha256" : "compat.sha256";
        exchange(ssl, fd, server, "http/1.1", server ? NULL : fingerprint);
        check_session12(ssl, round != 0, tickets);
        check_group12(ssl, group);
        CHECK(!strcmp(SSL_get_cipher_name(ssl), suites12[suite]));
        if (server && tickets) CHECK(SSL_CTX_sess_number(ctx) == 0);
        if (!server && !round) session = SSL_get1_session(ssl);
        if (session) CHECK(SSL_get0_peer_certificate(ssl) == SSL_SESSION_get0_peer(session));
        SSL_free(ssl);
        close_loopback(fd);
    }
    SSL_SESSION_free(session);
    if (server) close_loopback(listener);
    SSL_CTX_free(ctx);
    printf("TLS 1.2 %s %s %s with OpenSSL passed full and two resumed %s handshakes\n",
           group, tickets ? "ticket" : "session ID", server ? "server" : "client", suites12[suite]);
}

static int session12_events;
static int session12_new(SSL *ssl, SSL_SESSION *session) {
    CHECK(SSL_get_session(ssl) == session && !SSL_session_reused(ssl));
    CHECK(SSL_SESSION_get_protocol_version(session) == TLS1_2_VERSION);
    ++session12_events;
    return 0;
}

static void reject_ticket12(SSL_CTX *clients, SSL_CTX *servers, SSL_SESSION *session) {
    SSL *client = session12_client(clients, session, host);
    SSL *server = SSL_new(servers);
    CHECK(server);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    const unsigned char *ticket;
    size_t length;
    SSL_SESSION_get0_ticket(session, &ticket, &length);
    unsigned char record[4096];
    int n = BIO_read(SSL_get_wbio(client), record, sizeof(record));
    CHECK(n > 0 && length > 0 && length < (size_t)n);
    size_t offset = 0;
    while (offset + length <= (size_t)n && memcmp(record + offset, ticket, length)) ++offset;
    CHECK(offset + length <= (size_t)n);
    record[offset + length - 1] ^= 1;
    CHECK(BIO_write(SSL_get_rbio(server), record, n) == n);
    CHECK(wants_io(server, SSL_accept(server)));
    // A corrupt ticket must lead to a new full flight, never an echo of the
    // offered ID or a ChangeCipherSpec in place of the certificate.
    n = BIO_read(SSL_get_wbio(server), record, sizeof(record));
    CHECK(n > 43 && record[5] == 2 && record[43] == 0);
    int next = 5 + 256 * record[3] + record[4];
    CHECK(next + 5 < n && record[next] == 22 && record[next + 5] == 11);
    CHECK(!SSL_get_session(server));
    SSL_free(client);
    SSL_free(server);
}

static void ticket12_wire(int omit, int corrupt) {
    SSL_CTX *clients = session12_context(0, 0, 0);
    SSL_CTX *servers = session12_context(1, 0, 0);
    SSL *client = session12_client(clients, NULL, host), *server = SSL_new(servers);
    CHECK(server && (SSL_set_options(client, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET));
    CHECK(SSL_get_options(client) & SSL_OP_NO_TICKET);
    CHECK(!SSL_clear_options(client, SSL_OP_NO_TICKET));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(wants_io(server, SSL_accept(server)));
    copy_wire(server, client);
    CHECK(wants_io(client, SSL_connect(client)));
    copy_wire(client, server);
    CHECK(SSL_accept(server) == 1);
    unsigned char record[4096];
    BIO *output = SSL_get_wbio(server), *input = SSL_get_rbio(client);
    CHECK(BIO_read(output, record, 5) == 5 && record[0] == 22);
    int size = 256 * record[3] + record[4];
    CHECK(size > 10 && size <= (int)sizeof(record) - 5);
    CHECK(BIO_read(output, record + 5, size) == size && record[5] == 4);
    if (!omit) {
        if (corrupt) record[4 + size] ^= 1;
        // Fragment NewSessionTicket between records and withhold Finished.
        record[3] = 0;
        record[4] = 2;
        CHECK(BIO_write(input, record, 7) == 7);
        CHECK(wants_io(client, SSL_connect(client)));
        record[3] = (unsigned char)((size - 2) >> 8);
        record[4] = (unsigned char)(size - 2);
        CHECK(BIO_write(input, record, 5) == 5 && BIO_write(input, record + 7, size - 2) == size - 2);
        CHECK(wants_io(client, SSL_connect(client)) && !SSL_get_session(client));
    }
    copy_wire(server, client);
    int result = SSL_connect(client);
    if (omit || corrupt) {
        CHECK(result < 0 && SSL_get_error(client, result) == SSL_ERROR_SSL && ERR_get_error());
        CHECK(!SSL_get_session(client) && !SSL_is_init_finished(client));
        ERR_clear_error();
    } else {
        CHECK(result == 1);
        check_session12(client, 0, 1);
    }
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
}

static void session12_memory(int tickets) {
    SSL_CTX *clients = session12_context(0, 0, 0);
    SSL_CTX *servers = session12_context(1, 0, 1);
    session12_events = 0;
    CHECK(SSL_CTX_set_options(servers, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET);
    CHECK(SSL_CTX_get_options(servers) & SSL_OP_NO_TICKET);
    if (tickets) CHECK(!SSL_CTX_clear_options(servers, SSL_OP_NO_TICKET));
    else CHECK(SSL_CTX_set_options(clients, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(clients, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(clients, session12_new);
    SSL_CTX_sess_set_new_cb(servers, session12_new);
    SSL_SESSION *session = NULL;
    for (int round = 0; round < (tickets ? 5 : 4); ++round) {
        if (round == 2) SSL_CTX_flush_sessions(servers, 0);
        // Changing the server credentials retires the ticket wrapping key.
        if (tickets && round == 3) CHECK(SSL_CTX_use_PrivateKey_file(servers, "compat-key.pem", SSL_FILETYPE_PEM));
        SSL *client = session12_client(clients, session, host);
        SSL *server = SSL_new(servers);
        BIO *a = NULL, *b = NULL;
        CHECK(server && BIO_new_bio_pair(&a, 4096, &b, 4096));
        SSL_set_bio(client, a, a);
        SSL_set_bio(server, b, b);
        connect_endpoints(client, server);
        int resumed = round != 0 && round != (tickets ? 3 : 2);
        check_session12(client, resumed, tickets);
        check_session12(server, resumed, tickets);
        CHECK(session12_events == (round < (tickets ? 3 : 2) ? 2 : 4));
        CHECK(SSL_CTX_sess_number(servers) == (tickets ? 0 : 1));
        if (tickets && !resumed) {
            unsigned long lifetime = SSL_SESSION_get_ticket_lifetime_hint(SSL_get_session(client));
            CHECK(lifetime > 0 && lifetime <= 300);
        }
        unsigned int n, m;
        const unsigned char *id = SSL_SESSION_get_id(SSL_get_session(client), &n);
        const unsigned char *other = SSL_SESSION_get_id(SSL_get_session(server), &m);
        CHECK(n == 32 && n == m && !memcmp(id, other, n));
        if (!resumed) {
            if (session) {
                const unsigned char *old = SSL_SESSION_get_id(session, &m);
                CHECK(memcmp(id, old, n));
            }
            SSL_SESSION_free(session);
            session = SSL_get1_session(client);
        }
        CHECK(SSL_get0_peer_certificate(client) == SSL_SESSION_get0_peer(session));
        if (tickets && !round) reject_ticket12(clients, servers, session);
        char byte;
        CHECK(SSL_write(client, "a", 1) == 1 && SSL_read(server, &byte, 1) == 1 && byte == 'a');
        CHECK(SSL_write(server, "b", 1) == 1 && SSL_read(client, &byte, 1) == 1 && byte == 'b');
        SSL_free(client);
        SSL_free(server);
    }
    SSL *wrong = session12_client(clients, session, alternate);
    SSL_set_bio(wrong, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int result = SSL_connect(wrong);
    CHECK(result < 0 && SSL_get_error(wrong, result) == SSL_ERROR_SSL);
    CHECK(!BIO_ctrl_pending(SSL_get_wbio(wrong)));
    ERR_clear_error();
    SSL_free(wrong);
    CHECK(SSL_CTX_remove_session(clients, session) && !SSL_SESSION_is_resumable(session));
    SSL_SESSION_free(session);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
    printf("TLS 1.2 %s callbacks, fallback, scope and application data passed\n", tickets ? "ticket" : "session ID");
}

static void session_callback_test(void) {
    SSL_CTX *clients = ticket_context(0, "MLKEM768", cipher);
    SSL_CTX *servers = ticket_context(1, "MLKEM768", cipher);
    CHECK(SSL_CTX_get_session_cache_mode(clients) == SSL_SESS_CACHE_SERVER);
    CHECK(SSL_CTX_set_session_cache_mode(clients, SSL_SESS_CACHE_CLIENT) == SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_new_cb(clients, notify_client);
    SSL_CTX_sess_set_new_cb(servers, notify_server);
    SSL_CTX_sess_set_remove_cb(clients, removed);
    SSL_CTX_sess_set_remove_cb(servers, removed);
    SSL_CTX_sess_set_get_cb(servers, unexpected_lookup);
    CHECK(SSL_CTX_sess_get_new_cb(clients) == notify_client);
    CHECK(SSL_CTX_sess_get_remove_cb(servers) == removed);
    CHECK(SSL_CTX_sess_get_get_cb(servers) == unexpected_lookup);
    SSL_SESSION *ticket = NULL;
    for (int round = 0; round < 2; ++round) {
        SSL *client = ticket_client(clients, ticket);
        SSL *server = SSL_new(servers);
        BIO *a = NULL, *b = NULL;
        CHECK(server && BIO_new_bio_pair(&a, 4096, &b, 4096));
        SSL_set_bio(client, a, a);
        SSL_set_bio(server, b, b);
        connect_endpoints(client, server);
        CHECK(SSL_session_reused(client) == round && SSL_session_reused(server) == round);
        CHECK(!lookup_events && server_events == round + 1 && client_events == round);
        char byte;
        size_t n = 0;
        CHECK(!SSL_peek_ex(client, &byte, 1, &n) && SSL_get_error(client, 0) == SSL_ERROR_WANT_READ);
        CHECK(client_events == round + 1 && SSL_CTX_sess_number(clients) == 1);
        CHECK(SSL_CTX_sess_number(servers) == 1 && removals == round * 2);
        ticket = take_ticket(client, 1024);
        unsigned int client_length, server_length;
        const unsigned char *client_id = SSL_SESSION_get_id(ticket, &client_length);
        const unsigned char *server_id = SSL_SESSION_get_id(retained, &server_length);
        CHECK(client_length == 32 && server_length == 32 && !memcmp(client_id, server_id, 32));
        CHECK(!SSL_CTX_add_session(clients, ticket) && !SSL_CTX_add_session(servers, ticket));
        SSL_free(client);
        SSL_free(server);
    }
    CHECK(SSL_CTX_remove_session(clients, ticket) && !SSL_CTX_remove_session(clients, ticket));
    CHECK(removals == 3 && !SSL_SESSION_is_resumable(ticket));
    SSL_SESSION_free(ticket);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
    CHECK(removals == 4 && !SSL_SESSION_is_resumable(retained));
    SSL_SESSION_free(retained);
    retained = NULL;
    puts("TLS 1.3 session callback timing, ownership, cache hits and removal passed");
}

static void session_memory_test(const char *suite, int alpn) {
    SSL_CTX *clients = ticket_context(0, "MLKEM768", suite);
    SSL_CTX *servers = ticket_context(1, "MLKEM768", suite);
    if (alpn) {
        CHECK(!SSL_CTX_set_alpn_protos(clients, offers, sizeof(offers)-1));
        SSL_CTX_set_alpn_select_cb(servers, select_protocol, NULL);
    }
    SSL *client = ticket_client(clients, NULL);
    SSL *server = SSL_new(servers);
    CHECK(server);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(SSL_connect(client) < 0 && wants_io(client, -1));
    copy_wire(client, server);
    CHECK(SSL_accept(server) < 0 && wants_io(server, -1));
    copy_wire(server, client);
    CHECK(SSL_connect(client) == 1);
    copy_wire(client, server);
    CHECK(SSL_accept(server) == 1);
    copy_wire(server, client);
    char buffer[1024];
    CHECK(SSL_read(client, buffer, sizeof(buffer)) < 0 && wants_io(client, -1));
    SSL_SESSION *ticket = take_ticket(client, 1024);
    const unsigned char *selected;
    size_t selected_size;
    SSL_SESSION_get0_alpn_selected(ticket, &selected, &selected_size);
    CHECK(alpn ? selected_size == 8 && !memcmp(selected, "http/1.1", 8) : !selected && !selected_size);
    SSL_free(client);
    SSL_free(server);

    // A changed identity must fail before any ClientHello or early data is sent.
    client = SSL_new(clients);
    CHECK(client && SSL_set_session(client, ticket) && SSL_set1_host(client, alternate));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    size_t n;
    CHECK(!SSL_write_early_data(client, "bad", 3, &n) && n == 0);
    CHECK(!BIO_ctrl_pending(SSL_get_wbio(client)) && SSL_SESSION_is_resumable(ticket));
    ERR_clear_error();
    SSL_free(client);

    // Even suites with the same digest must use the original record protection.
    CHECK(SSL_CTX_set_ciphersuites(clients, !strcmp(suite, ticket_suites[0]) ? ticket_suites[1] : ticket_suites[0]));
    client = SSL_new(clients);
    CHECK(client && SSL_set_session(client, ticket) && SSL_set1_host(client, host));
    CHECK(SSL_set_tlsext_host_name(client, host));
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(!SSL_write_early_data(client, "bad", 3, &n) && n == 0);
    CHECK(!BIO_ctrl_pending(SSL_get_wbio(client)) && SSL_SESSION_is_resumable(ticket));
    ERR_clear_error();
    SSL_free(client);
    CHECK(SSL_CTX_set_ciphersuites(clients, suite));

    if (alpn) {
        client = SSL_new(clients);
        CHECK(client && SSL_set_session(client, ticket) && SSL_set1_host(client, host));
        CHECK(SSL_set_tlsext_host_name(client, host));
        CHECK(!SSL_set_alpn_protos(client, (const unsigned char *)"\x02h2", 3));
        SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        CHECK(!SSL_write_early_data(client, "bad", 3, &n) && n == 0);
        CHECK(!BIO_ctrl_pending(SSL_get_wbio(client)) && SSL_SESSION_is_resumable(ticket));
        ERR_clear_error();
        SSL_free(client);
    }

    CHECK(SSL_SESSION_up_ref(ticket));
    client = ticket_client(clients, ticket);
    server = SSL_new(servers);
    CHECK(server);
    SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    CHECK(SSL_read_early_data(server, buffer, sizeof(buffer), &n) == SSL_READ_EARLY_DATA_ERROR);
    CHECK(wants_io(server, 0) && n == 0);
    memset(buffer, 42, sizeof(buffer));
    send_early(client, buffer, 512);
    send_early(client, buffer + 512, 512);
    CHECK(!SSL_SESSION_is_resumable(ticket));
    SSL *duplicate = SSL_new(clients);
    CHECK(duplicate && !SSL_set_session(duplicate, ticket));
    ERR_clear_error();
    SSL_free(duplicate);
    SSL_SESSION_free(ticket);
    copy_wire(client, server);
    memset(buffer, 0, sizeof(buffer));
    CHECK(SSL_read_early_data(server, buffer, sizeof(buffer), &n) == SSL_READ_EARLY_DATA_SUCCESS);
    CHECK(n == sizeof(buffer) && !SSL_is_init_finished(server));
    unsigned char early_client[64], early_server[64];
    CHECK(SSL_export_keying_material_early(client, early_client, sizeof(early_client), "early", 5, NULL, 0));
    CHECK(SSL_export_keying_material_early(server, early_server, sizeof(early_server), "early", 5, NULL, 0));
    CHECK(!memcmp(early_client, early_server, sizeof(early_client)));
    CHECK(!SSL_export_keying_material(server, early_server, sizeof(early_server), "early", 5, NULL, 0, 0));
    unsigned int early_protocol_size;
    SSL_get0_alpn_selected(server, &selected, &early_protocol_size);
    CHECK(alpn ? early_protocol_size == 8 && !memcmp(selected, "http/1.1", 8) : !early_protocol_size);
    for (size_t i = 0; i < n; i++) CHECK(buffer[i] == 42);
    copy_wire(server, client);
    CHECK(SSL_connect(client) == 1 && SSL_session_reused(client));
    CHECK(SSL_get0_peer_certificate(client) && !SSL_get_peer_cert_chain(client) && !SSL_get0_verified_chain(client));
    copy_wire(client, server);
    CHECK(SSL_read_early_data(server, buffer, sizeof(buffer), &n) == SSL_READ_EARLY_DATA_FINISH);
    CHECK(SSL_accept(server) == 1 && SSL_session_reused(server));
    CHECK(SSL_get_early_data_status(client) == SSL_EARLY_DATA_ACCEPTED);
    CHECK(SSL_get_early_data_status(server) == SSL_EARLY_DATA_ACCEPTED);
    unsigned char regular[64];
    CHECK(SSL_export_keying_material(client, regular, sizeof(regular), "early", 5, NULL, 0, 0));
    CHECK(SSL_export_keying_material(server, early_server, sizeof(early_server), "early", 5, NULL, 0, 0));
    CHECK(!memcmp(regular, early_server, sizeof(regular)) && memcmp(early_client, regular, sizeof(regular)));
    if (alpn) {
        // The same ticket must not authorize early data after the listener
        // stops selecting the original protocol.
        copy_wire(server, client);
        CHECK(SSL_read(client, buffer, sizeof(buffer)) < 0 && wants_io(client, -1));
        ticket = take_ticket(client, 1024);
        SSL_free(client);
        SSL_free(server);
        SSL_CTX_set_alpn_select_cb(servers, NULL, NULL);
        client = ticket_client(clients, ticket);
        server = SSL_new(servers);
        CHECK(server);
        SSL_set_bio(client, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        SSL_set_bio(server, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        send_early(client, "bad", 3);
        copy_wire(client, server);
        CHECK(SSL_read_early_data(server, buffer, sizeof(buffer), &n) == SSL_READ_EARLY_DATA_FINISH);
        CHECK(n == 0);
        copy_wire(server, client);
        CHECK(SSL_connect(client) < 0 && SSL_get_error(client, -1) == SSL_ERROR_SSL);
        ERR_clear_error();
    }
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(clients);
    SSL_CTX_free(servers);
    printf("English SSL %s %s memory BIO ticket binding and 0-RTT passed\n", suite, alpn ? "ALPN" : "default");
}

static void receive_early(SSL *ssl, const char *expected) {
    char buffer[1024];
    size_t used = 0, n;
    for (;;) {
        int result = SSL_read_early_data(ssl, buffer + used, 3, &n);
        if (result == SSL_READ_EARLY_DATA_ERROR && wants_io(ssl, result)) continue;
        if (result == SSL_READ_EARLY_DATA_FINISH) {
            CHECK(n == 0);
            break;
        }
        CHECK(result == SSL_READ_EARLY_DATA_SUCCESS && n && used + n <= strlen(expected));
        used += n;
    }
    CHECK(used == strlen(expected) && !memcmp(buffer, expected, used));
}

static void ticket_http(SSL *ssl, int server, int reused) {
    const char *request = "GET / HTTP/1.0\r\n\r\n";
    const char *reply = "HTTP/1.0 200 OK\r\n\r\nBhash ML-KEM session\n";
    char buffer[32768];
    size_t used = 0;
    int result;
    if (!server) {
        do { result = SSL_write(ssl, request, (int)strlen(request)); } while (wants_io(ssl, result));
        CHECK(result == (int)strlen(request));
    }
    for (;;) {
        CHECK(used < sizeof(buffer)-1);
        result = SSL_read(ssl, buffer + used, (int)(sizeof(buffer)-1-used));
        if (wants_io(ssl, result)) continue;
        CHECK(result > 0);
        used += (size_t)result;
        buffer[used] = 0;
        if (strstr(buffer, server ? "\r\n\r\n" : "</pre></BODY></HTML>")) break;
    }
    if (server) {
        CHECK(!memcmp(buffer, "GET /", 5));
        do { result = SSL_write(ssl, reply, (int)strlen(reply)); } while (wants_io(ssl, result));
        CHECK(result == (int)strlen(reply));
    } else {
        CHECK(strstr(buffer, reused ? "Reused, TLSv1.3" : "New, TLSv1.3"));
    }
}

static void ssl_session_network(int port, const char *group, int early, const char *suite, int alpn) {
    int server = !port, listener = server ? open_loopback(0) : -1;
    CHECK(!server || listener >= 0);
    SSL_CTX *ctx = ticket_context(server, group, suite);
    if (alpn && server) SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    if (alpn && !server) CHECK(!SSL_CTX_set_alpn_protos(ctx, offers, sizeof(offers)-1));
    SSL_SESSION *session = NULL;
    int rounds = server ? 4 : early ? 2 : 3;
    for (int round = 0; round < rounds; round++) {
        int fd = server ? accept_loopback(listener) : open_loopback(port);
        if (server && round == 3) CHECK(SSL_CTX_set1_groups_list(ctx, "X25519"));
        SSL *ssl = server ? SSL_new(ctx) : ticket_client(ctx, session);
        session = NULL;
        CHECK(fd >= 0 && ssl && SSL_set_fd(ssl, fd));
        int expected = SSL_EARLY_DATA_NOT_SENT;
        if (server) {
            CHECK(SSL_get_max_early_data(ssl) == 1024);
            if (round >= 2) CHECK(SSL_set_max_early_data(ssl, 0));
            receive_early(ssl, round == 1 ? "openssl-early" : "");
            if (round == 1) expected = SSL_EARLY_DATA_ACCEPTED;
            if (round == 2) expected = SSL_EARLY_DATA_REJECTED;
        } else if (early && round) {
            send_early(ssl, "bhash-early", 11);
            expected = SSL_EARLY_DATA_ACCEPTED;
        }
        int result;
        do { result = server ? SSL_accept(ssl) : SSL_connect(ssl); } while (wants_io(ssl, result));
        int reused = round != 0 && !(server && round == 3);
        if (result != 1 || SSL_session_reused(ssl) != reused)
            fprintf(stderr, "%s %s round %d handshake returned %d, reused %d\n",
                    group, server ? "server" : "client", round, result, SSL_session_reused(ssl));
        CHECK(result == 1 && SSL_session_reused(ssl) == reused);
        CHECK(!strcmp(SSL_get_cipher_name(ssl), suite));
        const unsigned char *protocol;
        unsigned int protocol_size;
        SSL_get0_alpn_selected(ssl, &protocol, &protocol_size);
        CHECK(alpn ? protocol_size == 8 && !memcmp(protocol, "http/1.1", 8) : !protocol_size);
        CHECK(SSL_get_early_data_status(ssl) == expected);
        CHECK(!strcmp(SSL_get0_group_name(ssl), server && round == 3 ? "X25519" : group));
        if (!server) {
            CHECK(SSL_get_verify_result(ssl) == X509_V_OK && SSL_get0_peer_certificate(ssl));
            CHECK(SSL_get0_peername(ssl) && !strcmp(SSL_get0_peername(ssl), host));
        }
        if (!early) ticket_http(ssl, server, reused);
        if (!server) {
            while (!SSL_SESSION_is_resumable(SSL_get_session(ssl))) {
                char byte;
                result = SSL_read(ssl, &byte, 1);
                CHECK(wants_io(ssl, result));
            }
            session = take_ticket(ssl, early ? 1024 : 0);
        }
        do { result = SSL_shutdown(ssl); } while (wants_io(ssl, result));
        CHECK(result >= 0);
        SSL_free(ssl);
        close_loopback(fd);
    }
    SSL_SESSION_free(session);
    SSL_CTX_free(ctx);
    if (server) close_loopback(listener);
    printf("English SSL %s %s %s %s %s with OpenSSL passed\n", suite, group, alpn ? "ALPN" : "default", server ? "server" : "client",
           server || early ? "0-RTT" : "session resumption");
}
#endif

int main(int argc, char **argv) {
    if (argc == 1) {
        crypto_test();
        bio_pair_test();
        file_bio_test();
        error_queue_test();
        bio_ownership_test();
        post_auth_test(0, 1, 1, -1);
        post_auth_test(1, 1, 1, -1);
        post_auth_test(1, 0, 0, -1);
        post_auth_test(1, 0, 1, -1);
        post_auth_test(1, 1, 1, 0);
        puts("TLS 1.3 post-handshake authentication policy and verification callbacks passed");
        socket_io_test(0);
        socket_io_test(1);
        puts("TLS socket backpressure, partial reads, shutdown and truncation tests passed");
        puts("BIO pairs, file BIO, ownership and error queue tests passed");
        for (int suite = -1; suite < (int)(sizeof(suites12) / sizeof(*suites12)); ++suite) {
            paired_io_test(suite, 0);
            paired_io_test(suite, 1);
        }
        puts("TLS 1.2 and 1.3 paired BIO blocked writes, peeking, shutdown and truncation tests passed");
        mldsa_test("mldsa44");
        mldsa_test("mldsa65");
        mldsa_test("mldsa87");
        memory12(0, 0);
        memory12(1, 0);
        memory12(0, 1);
#ifdef BHASH_OPENSSL_SSL_H
        void tls12_native_test(void);
        void kem_native_test(void);
        void mldsa_native_test(void);
        tls12_native_test();
        tls12_group_pair("X25519:P-256", "P-256:X25519", "P-256");
        tls12_group_pair("P-256:X25519", "X25519", "X25519");
        tls12_group_pair("secp256r1", "prime256v1", "P-256");
        tls12_group_pair("X25519", "P-256", NULL);
        tls12_bad_point(0);
        tls12_bad_point(1);
        puts("TLS 1.2 P-256 group order, fallback, disjoint lists and invalid points passed");
        chacha12_records(0);
        chacha12_records(1);
        puts("TLS 1.2 ChaCha20-Poly1305 record size, tag and replay checks passed");
        mtls12_memory(REQUIRED, 1, 0, -1, 0);
        mtls12_memory(REQUIRED, 1, 1, -1, 0);
        mtls12_memory(OPTIONAL, 1, 0, -1, 0);
        mtls12_memory(OPTIONAL, 0, 0, -1, 0);
        mtls12_memory(REQUIRED, 0, 1, -1, 0);
        mtls12_memory(SERVER_ONLY, 1, 0, -1, 0);
        mtls12_memory(REQUIRED, 1, 0, 0, 0);
        mtls12_memory(OPTIONAL, 1, 0, -1, 1);
        mtls12_proof(0);
        mtls12_proof(1);
        puts("TLS 1.2 mTLS policy, callbacks, shared listener and CertificateVerify checks passed");
        fragmented_hello(TLS1_2_VERSION, 0);
        fragmented_hello(TLS1_3_VERSION, 0);
        fragmented_hello(TLS1_3_VERSION, 1);
        range_rejections();
        puts("TLS version range fragmented ClientHello, downgrade marker and rejection checks passed");
        kem_native_test();
        session_callback_test();
        session12_memory(0);
        session12_memory(1);
        ticket12_wire(0, 0);
        ticket12_wire(1, 0);
        ticket12_wire(0, 1);
        puts("TLS 1.2 ticket tampering, fragmentation and Finished authentication passed");
        for (size_t i = 0; i < sizeof(ticket_suites) / sizeof(ticket_suites[0]); i++)
            for (int alpn = 0; alpn <= 1; ++alpn)
                session_memory_test(ticket_suites[i], alpn);
        mldsa_native_test();
#endif
        puts("TLS 1.2 memory BIO, hostname verification and shutdown tests passed");
        san_checks();
        callback_test(-1);
        callback_test(1);
        offline_test(0, 0);
        offline_test(1, 0);
        offline_test(0, 1);
        puts("Peer chains, verification callbacks and offline X509_STORE_CTX checks passed");
        revocation_tests(0);
#ifdef BHASH_OPENSSL_SSL_H
        strict_status_tests(0);
        revocation_tests(1);
        strict_status_tests(1);
        status12_wire(0, 0);
        status12_wire(1, 0);
        status12_wire(0, 1);
        puts("TLS 1.2 OCSP fragmented, omitted and malformed CertificateStatus checks passed");
        group_list_checks();
#endif
        mismatched_key();
        memory_test(SERVER_ONLY, 0, SUCCESS);
        memory_test(SERVER_ONLY, 0, X25519_FIRST);
        memory_test(SERVER_ONLY, 1, SUCCESS);
        memory_test(SERVER_ONLY, 0, WRONG_HOST);
        memory_test(REQUIRED, 1, SUCCESS);
        memory_test(OPTIONAL, 1, SUCCESS);
        memory_test(OPTIONAL, 0, SUCCESS);
        memory_test(REQUIRED, 0, MISSING_CLIENT);
        memory_test(REQUIRED, 1, UNTRUSTED_CLIENT);
        memory_test(OPTIONAL, 1, UNTRUSTED_CLIENT);
        memory_test(REQUIRED, 1, DEPTH_EXCEEDED);
        sni_memory_test();
        puts("OpenSSL compatibility memory mTLS, optional authentication and rejection tests passed");
    } else if ((argc == 4 || argc == 5) && !strcmp(argv[2], "tls12")) {
        network12(atoi(argv[1]), tls12_profile(argv[3]), argc == 5 ? argv[4] : "X25519");
#ifdef BHASH_OPENSSL_SSL_H
    } else if ((argc == 4 || argc == 5) && (!strcmp(argv[2], "tls12-session") || !strcmp(argv[2], "tls12-ticket"))) {
        session12_network(atoi(argv[1]), tls12_profile(argv[3]), !strcmp(argv[2], "tls12-ticket"),
                          argc == 5 ? argv[4] : "X25519");
    } else if ((argc == 4 || argc == 5) && !strcmp(argv[2], "tls12-mtls")) {
        mtls12_network(atoi(argv[1]), argv[3], argc == 5 ? argv[4] : "X25519");
    } else if (argc == 3 && !strcmp(argv[2], "range")) {
        range_network();
    } else if ((argc == 4 || argc == 5) && !strncmp(argv[2], "ssl-early-", 10)) {
        CHECK(atoi(argv[1]) > 0);
        ssl_session_network(atoi(argv[1]), argv[2] + 10, 1, argv[3], argc == 5);
    } else if ((argc == 4 || argc == 5) && !strncmp(argv[2], "ssl-session-", 12)) {
        ssl_session_network(atoi(argv[1]), argv[2] + 12, 0, argv[3], argc == 5);
#endif
    } else if ((argc == 4 || argc == 5) && !strncmp(argv[2], "early-", 6)) {
        void kem_session_network(int, const char *, int, const char *, int);
        CHECK(atoi(argv[1]) > 0);
        kem_session_network(atoi(argv[1]), argv[2] + 6, 1, argv[3], argc == 5);
    } else if ((argc == 4 || argc == 5) && !strncmp(argv[2], "session-", 8)) {
        void kem_session_network(int, const char *, int, const char *, int);
        kem_session_network(atoi(argv[1]), argv[2] + 8, 0, argv[3], argc == 5);
    } else if (argc == 3 && !strncmp(argv[2], "preset-", 7)) {
        kem_network(atoi(argv[1]), argv[2] + 7, DEFAULT_GROUPS);
    } else if (argc == 3 && !strncmp(argv[2], "multi-", 6)) {
        kem_network(atoi(argv[1]), argv[2] + 6, MULTIPLE_SHARES);
    } else if (argc == 3 && !strcmp(argv[2], "tuple")) {
        kem_network(atoi(argv[1]), "MLKEM768", TUPLE_SELECTION);
    } else if (argc == 3 && !strncmp(argv[2], "prefs-", 6)) {
        kem_network(atoi(argv[1]), argv[2] + 6, GROUP_LIST);
    } else if (argc == 3 && !strncmp(argv[2], "retry-", 6)) {
        kem_network(atoi(argv[1]), argv[2] + 6, DEFERRED_SHARE);
    } else if (argc == 3 && (!strcmp(argv[2], "MLKEM512") || !strcmp(argv[2], "MLKEM768") ||
                             !strcmp(argv[2], "MLKEM1024"))) {
        kem_network(atoi(argv[1]), argv[2], SINGLE_GROUP);
    } else if (argc == 3 && !strcmp(argv[2], "hybrid")) {
        kem_network(atoi(argv[1]), "X25519MLKEM768", SINGLE_GROUP);
    } else if (argc == 3 && !strcmp(argv[2], "p256hybrid")) {
        kem_network(atoi(argv[1]), "SecP256r1MLKEM768", SINGLE_GROUP);
    } else if (argc == 3 && !strcmp(argv[2], "p384hybrid")) {
        kem_network(atoi(argv[1]), "SecP384r1MLKEM1024", SINGLE_GROUP);
#ifdef BHASH_OPENSSL_SSL_H
    } else if (argc == 3 && !strcmp(argv[2], "p384-check")) {
        curve_checks();
    } else if (argc == 4 && (!strcmp(argv[2], "p384") || !strcmp(argv[2], "mixed"))) {
        CHECK(!strcmp(argv[3], "12") || !strcmp(argv[3], "13"));
        curve_network(atoi(argv[1]), !strcmp(argv[3], "12") ? TLS1_2_VERSION : TLS1_3_VERSION,
                      !strcmp(argv[2], "mixed"));
#endif
    } else if (argc == 3 && (!strcmp(argv[2], "mldsa44") || !strcmp(argv[2], "mldsa65") || !strcmp(argv[2], "mldsa87"))) {
        mldsa_network(atoi(argv[1]), argv[2]);
    } else if (argc == 3 && !strcmp(argv[2], "san")) {
        san_client(atoi(argv[1]));
    } else if (argc == 3 && !strcmp(argv[2], "ocsp12")) {
        network_test(0, 1);
    } else if (argc == 4 && (!strcmp(argv[2], "ocsp") || !strcmp(argv[2], "ocsp12"))) {
        status_client(atoi(argv[1]), argv[3], !strcmp(argv[2], "ocsp12"));
    } else {
        CHECK(argc == 2);
        network_test(atoi(argv[1]), 0);
    }
    return 0;
}
