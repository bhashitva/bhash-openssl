#ifndef BHASH_COMPAT_INTERNAL_H
#define BHASH_COMPAT_INTERNAL_H

#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <bhashopenssl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

int64_t bhash_compat_x25519(uintptr_t out, uintptr_t secret, uintptr_t peer);
int64_t bhash_compat_ed25519_public(uintptr_t out, uintptr_t seed);
int64_t bhash_compat_ed25519_point(uintptr_t key);
int64_t bhash_compat_ed25519_sign(uintptr_t out, uintptr_t seed, uintptr_t message, int64_t length);
int64_t bhash_compat_ed25519_verify(uintptr_t signature, uintptr_t key, uintptr_t message, int64_t length);
int64_t bhash_compat_ec_generate(uintptr_t out, int64_t width);
int64_t bhash_compat_ec_read_private_sized(uintptr_t out, uintptr_t der, int64_t length, int64_t capacity);
int64_t bhash_compat_ec_point(uintptr_t point, int64_t width);
int64_t bhash_compat_ec_sign(uintptr_t out, uintptr_t key, uintptr_t digest, int64_t width);
int64_t bhash_compat_ec_verify(uintptr_t sig, int64_t length, uintptr_t point, uintptr_t digest, int64_t width);
int64_t bhash_compat_ec_derive(uintptr_t out, uintptr_t key, uintptr_t point, int64_t width);
int64_t bhash_compat_rsa_generate_sized(uintptr_t out, int64_t capacity, int64_t width);
int64_t bhash_compat_rsa_private_size(uintptr_t der, int64_t length);
int64_t bhash_compat_rsa_read_public_sized(uintptr_t modulus, uintptr_t der, int64_t length, int64_t capacity);
int64_t bhash_compat_rsa_encode_sized(uintptr_t out, int64_t capacity, uintptr_t key, int64_t length,
                                     int64_t public_key, int64_t width);
int64_t bhash_compat_rsa_signature_sized(uintptr_t key, int64_t keylen, uintptr_t signature, uintptr_t digest,
                                        int64_t size, int64_t mgf_size, int64_t padding, int64_t saltlen,
                                        int64_t sign, int64_t width);
int64_t bhash_compat_random(uintptr_t dest, int64_t length);
int64_t bhash_compat_file(uintptr_t path, uintptr_t dest, int64_t capacity);
uintptr_t bhash_compat_bio_data(bhash_bio bio);
bhash_bio bhash_compat_bio_stream(uintptr_t context, uintptr_t read, uintptr_t write);
int64_t bhash_compat_key_update(bhash_tls13 tls, int64_t request);
int64_t bhash_compat_export(bhash_tls13 tls, uintptr_t out, int64_t length, uintptr_t label,
                            int64_t label_length, uintptr_t context, int64_t context_length, int64_t early);
int64_t bhash_compat_peek(bhash_tls13 tls, uintptr_t dest, int64_t size, int64_t version);
int64_t bhash_compat_trust(uintptr_t file, uintptr_t directory);
bhash_tls13 bhash_compat_client(uintptr_t file, uintptr_t directory, uintptr_t reference,
    bhash_bio input, bhash_bio output, uintptr_t protocols, int64_t length, uintptr_t presentation);
bhash_tls13 bhash_compat_server(bhash_bio input, bhash_bio output, int64_t cipher,
    uintptr_t sni, uintptr_t alpn, uintptr_t context, int64_t version, uintptr_t groups, int64_t group_count, int64_t tuple_ends);
int64_t bhash_compat_negotiate(bhash_tls13 tls, int64_t cipher12, uintptr_t version,
                               uintptr_t groups, int64_t count);
int64_t bhash_compat_server_identity(bhash_tls13 tls, uintptr_t chain, int64_t count,
    uintptr_t key, int64_t length);
int64_t bhash_compat_tls_info(bhash_tls13 tls, uintptr_t dest);
bhash_dtls12 bhash_compat_dtls_start(uintptr_t first, uintptr_t second, uintptr_t third, uintptr_t fourth,
                                    int64_t server, int64_t cipher, int64_t mtu);
int64_t bhash_compat_dtls_timer(bhash_dtls12 conn, uintptr_t now);
int64_t bhash_compat_session_valid(bhash_tls13_session session);
bhash_tls13 bhash_compat_resume(bhash_tls13_session session, bhash_bio input, bhash_bio output, int64_t options);
int64_t bhash_compat_enable_tickets(bhash_tls13 tls, uintptr_t callback, uintptr_t context, int64_t limit, int64_t read);
int64_t bhash_compat_early_pending(bhash_tls13 tls);
int64_t bhash_compat_reused(bhash_tls13 tls);
int64_t bhash_compat_cert(uintptr_t view, uintptr_t der, int64_t length);
int64_t bhash_compat_ip(uintptr_t text, int64_t length, uintptr_t out);
int64_t bhash_compat_dns(uintptr_t name, int64_t length);
int64_t bhash_compat_san(uintptr_t extensions, uintptr_t end, uintptr_t name, int64_t length,
    int64_t type, int64_t no_wildcards, uintptr_t matched);
int64_t bhash_compat_key_type(uintptr_t der, int64_t length);
int64_t bhash_compat_mlkem_generate(int64_t rank, uintptr_t seed, uintptr_t key, int64_t random);
int64_t bhash_compat_mlkem_encapsulate(int64_t rank, uintptr_t key, uintptr_t ciphertext, uintptr_t secret);
int64_t bhash_compat_mlkem_decapsulate(int64_t rank, uintptr_t key, uintptr_t ciphertext, uintptr_t secret);
int64_t bhash_compat_mlkem_validate(int64_t rank, uintptr_t key, int64_t private_key);
int64_t bhash_compat_mldsa_generate(int64_t profile, uintptr_t seed, uintptr_t priv, uintptr_t pub, int64_t random);
int64_t bhash_compat_mldsa_import(int64_t profile, uintptr_t priv, uintptr_t pub);
int64_t bhash_compat_mldsa_operation(int64_t profile, uintptr_t key, uintptr_t msg, int64_t length,
                                    uintptr_t sig, uintptr_t context);
uintptr_t bhash_compat_mldsa_seed(uintptr_t der, int64_t length);
int64_t bhash_compat_slh_dsa_key(int64_t profile, uintptr_t key, int64_t mode);
int64_t bhash_compat_slh_dsa_operation(int64_t profile, uintptr_t key, uintptr_t msg, int64_t length,
                                      uintptr_t sig, uintptr_t context);
int64_t bhash_compat_check_key(uintptr_t chain, int64_t count, uintptr_t key, int64_t length);
int64_t bhash_compat_check_client_key(uintptr_t chain, int64_t count, uintptr_t key, int64_t length);
int64_t bhash_compat_request_client(bhash_tls13 tls, uintptr_t file, uintptr_t directory,
                                    int64_t required, uintptr_t callback, uintptr_t context,
                                    int64_t depth, uintptr_t error);
int64_t bhash_compat_verify_chain(bhash_tls13 tls, uintptr_t file, uintptr_t directory,
    int64_t required, uintptr_t callback, uintptr_t context, int64_t depth, uintptr_t error);
int64_t bhash_compat_verify_cert(uintptr_t request, uintptr_t callback, uintptr_t context);
int64_t bhash_compat_status_requested(bhash_tls13 tls);
int64_t bhash_compat_staple(bhash_tls13 tls, uintptr_t file, uintptr_t directory, uintptr_t paths,
    int64_t count, uintptr_t response, int64_t length, int64_t leaf_only);
int64_t bhash_compat_crls(bhash_tls13 tls, uintptr_t file, uintptr_t paths, int64_t count,
    uintptr_t lists, int64_t list_count, int64_t leaf_only);
int64_t bhash_compat_shake(uintptr_t work, int64_t rate, uintptr_t source, int64_t count,
    uintptr_t out, int64_t length);
int64_t bhash_compat_sha3(uintptr_t work, int64_t size, uintptr_t source, int64_t count,
    int64_t total, uintptr_t out);
int64_t bhash_compat_hash(uintptr_t work, int64_t size, uintptr_t source, int64_t count,
    int64_t total, uintptr_t out);

void bhash_compat_cbc_init(uintptr_t work, uintptr_t key, int64_t key_length, uintptr_t iv);
int64_t bhash_compat_cbc_blocks(uintptr_t work, uintptr_t data, int64_t length, int64_t decrypt, int64_t unpad);
void bhash_compat_gcm_init(uintptr_t work, uintptr_t key, int64_t key_length, uintptr_t iv, int64_t iv_length);
void bhash_compat_gcm_pad(uintptr_t work, int64_t length);
void bhash_compat_gcm_update(uintptr_t work, uintptr_t out, uintptr_t in, int64_t length, int64_t previous, int64_t decrypt);
int64_t bhash_compat_gcm_final(uintptr_t work, int64_t length, int64_t aad_length, uintptr_t tag, int64_t tag_length);
void bhash_compat_chacha_init(uintptr_t work, uintptr_t key, uintptr_t iv);
void bhash_compat_chacha_pad(uintptr_t work, int64_t length);
void bhash_compat_chacha_update(uintptr_t work, uintptr_t out, uintptr_t in, int64_t length, int64_t previous, int64_t decrypt);
int64_t bhash_compat_chacha_final(uintptr_t work, int64_t length, int64_t aad_length, uintptr_t tag, int64_t tag_length);

enum compat_error {
    BAD_ARGUMENT = 1, NO_MEMORY, BAD_BIO, BAD_CERT, BAD_KEY, BAD_TRUST,
    BAD_DIGEST, BAD_CONFIGURATION, BAD_HANDSHAKE, BAD_RECORD, BAD_REVOCATION, BAD_CIPHER, BAD_MAC, BAD_KDF, BAD_RANDOM
};

int compat_error_at(enum compat_error code, const char *file, int line, const char *function);
#define compat_error(code) compat_error_at((code), __FILE__, __LINE__, __func__)
void compat_clear(void *ptr, size_t length);
struct evp_cipher_st {
    const char *name, *alias;
    int key_length, mode;
    OSSL_LIB_CTX *owner;
};

struct evp_mac_st {
    const char *name;
    OSSL_LIB_CTX *owner;
};

struct evp_kdf_st {
    const char *name, *description;
    enum { COMPAT_HKDF, COMPAT_PBKDF2 } kind;
    OSSL_LIB_CTX *owner;
};

int compat_same_name(const char *a, const char *b);
int compat_libctx_up_ref(OSSL_LIB_CTX *ctx);
OSSL_PROVIDER *compat_default_provider(OSSL_LIB_CTX *ctx);
struct compat_property **compat_default_properties(OSSL_LIB_CTX *ctx);
int compat_properties_match(OSSL_LIB_CTX *libctx, const char *query);
char *compat_property_param(const OSSL_PARAM *param);
EVP_MD *compat_digest_in_context(OSSL_LIB_CTX *ctx, const char *name);
const EVP_MD *compat_digest_by_name(const char *name);
int compat_hmac_set_key(EVP_MAC_CTX *ctx, const EVP_MD *md, const unsigned char *key, size_t keylen);

enum { MAX_DIGEST_BLOCK = 144 };
struct evp_md_ctx_st {
    const EVP_MD *md;
    EVP_PKEY_CTX *pctx;
    uint64_t work[208];
    unsigned char tail[MAX_DIGEST_BLOCK];
    enum { ABSORBING, SQUEEZING, FINALIZED } phase;
    size_t used, total, xoflen;
};
int64_t bhash_compat_quic_match_id(bhash_quic conn, uintptr_t id);
int64_t bhash_compat_quic_timer(bhash_quic conn, uintptr_t now);
int64_t bhash_compat_quic_queued(bhash_quic conn);
struct quic_options {
    uintptr_t groups;
    int64_t count, mask, cipher;
};
bhash_quic bhash_compat_quic_client(uintptr_t file, uintptr_t directory, uintptr_t host, int64_t length,
    uintptr_t alpn, int64_t alpn_size, uintptr_t options);
bhash_quic bhash_compat_quic_server_list(uintptr_t chain, int64_t count, uintptr_t key, int64_t key_size,
    uintptr_t alpn, int64_t alpn_size, uintptr_t options, uintptr_t callback, uintptr_t context);
int64_t bhash_compat_quic_cipher(bhash_quic conn);
bhash_quic bhash_compat_quic_resume(bhash_tls13_session session, uintptr_t limits, uintptr_t file, uintptr_t directory);
int64_t bhash_compat_quic_early(bhash_quic conn);
int64_t bhash_compat_quic_transport(bhash_quic conn, uintptr_t limits);
int64_t bhash_compat_quic_stream(bhash_quic conn, int64_t id, uintptr_t info);
enum quic_open_mode { QUIC_OPEN_BIDI, QUIC_ACCEPT, QUIC_OPEN_UNI };
int64_t bhash_compat_quic_open(bhash_quic conn, int64_t mode);
int64_t bhash_compat_quic_read(bhash_quic conn, int64_t id, uintptr_t dest, int64_t length, int64_t early);
int64_t bhash_compat_quic_write(bhash_quic conn, int64_t id, uintptr_t data, int64_t length);
int64_t bhash_compat_quic_finish(bhash_quic conn, int64_t id, int64_t error);
void bhash_compat_quic_release(bhash_quic conn, int64_t id);
int64_t bhash_compat_quic_policy(bhash_quic conn, int64_t error);

enum bio_kind { MEMORY_BIO, SOCKET_BIO, FILE_BIO, PAIR_BIO, DGRAM_BIO, DGRAM_PAIR_BIO };
struct bio_st {
    bhash_bio native;
    atomic_uint refs;
    enum bio_kind kind;
    int fd, flags, retry_reason, close_flag;
    FILE *stream;
    BIO *peer;
    unsigned char *buffer;
    size_t capacity, offset, used, requested;
    int write_closed;
    BIO_ADDR *remote, *local;
    int connected, no_trunc;
    unsigned int mtu;
};
int64_t pair_read(BIO *bio, void *buf, size_t length);
int64_t pair_write(BIO *bio, const void *buf, size_t length);
int pair_init(BIO *bio);
void pair_copy(const BIO *source, void *buf, size_t length);
int datagram_io(BIO *bio, void *data, size_t length, int reading, BIO_ADDR *peer, int batch);
size_t datagram_pending(BIO *bio);
size_t datagram_space(BIO *bio);
void datagram_close(BIO *bio);
int datagram_address_equal(const BIO_ADDR *a, const BIO_ADDR *b);
int datagram_ip(const BIO_ADDR *addr);

struct dtls_transport {
    bhash_dtls12 conn;
    BIO_ADDR *peer, *source;
    int64_t last;
    unsigned int mtu;
    size_t pending;
    int available, received;
    unsigned char wire[16384], data[2048];
};
void dtls_free(struct dtls_transport *d);
int dtls_bind(struct dtls_transport *d, BIO *input, BIO *output, int server);
int64_t dtls_delay(struct dtls_transport *d);
int dtls_tick(struct dtls_transport *d, BIO *output);
int dtls_events(struct dtls_transport *d, BIO *input, BIO *output);

struct quic_transport {
    bhash_quic conn;
    BIO_ADDR *peer, *source, *candidate;
    BIO *candidate_bio;
    int64_t active_path, candidate_path, pending_path, next_path;
    int64_t last;
    unsigned char packet[1200];
    size_t pending;
    unsigned char initial_id[20];
    size_t initial_size;

};
int quic_start(struct quic_transport *q, BIO *input, BIO *output, X509_STORE *trust,
               const char *host, const unsigned char *alpn, const struct quic_options *options,
               bhash_tls13_session ticket, const uint64_t *limits);
int quic_events(struct quic_transport *q, BIO *input, BIO *output);
int quic_tick(struct quic_transport *q, BIO *output);
int quic_receive(struct quic_transport *q, BIO *output, const void *packet, size_t size, const BIO_ADDR *source);
int64_t quic_delay(struct quic_transport *q);
int quic_timeout(int64_t delay, struct timeval *tv, int *infinite);
int quic_wait(SSL *ssl, struct quic_transport *q);
void quic_free(struct quic_transport *q);
void quic_promote_candidate(struct quic_transport *q);
int datagram_prepare(BIO *bio);
bhash_pem compat_read_pem(BIO *bio);
const unsigned char *compat_der_field(const unsigned char **cursor, const unsigned char *end,
                                      int tag, size_t *length);
int compat_write_pem(BIO *bio, const char *label, const unsigned char *data, size_t length);
EVP_PKEY *compat_pkcs8_decrypt(const unsigned char *data, size_t length, pem_password_cb *callback,
                               void *userdata, OSSL_LIB_CTX *libctx, const char *propq);
int compat_pkcs8_write(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher, const char *password,
                       int length, pem_password_cb *callback, void *userdata, OSSL_LIB_CTX *libctx,
                       const char *propq, int pem);

struct X509_name_st {
    const unsigned char *der;
    size_t length;
};
struct x509_st {
    atomic_uint refs;
    long version;
    X509_NAME subject, issuer;
    const unsigned char *extensions, *extensions_end;
    size_t length;
    unsigned char der[];
};
struct X509_VERIFY_PARAM_st {
    char host[254], peername[254];
    unsigned char ip[16];
    size_t ip_length;
    unsigned int flags;
    unsigned long verify_flags;
    int locked, authenticated;
};
struct X509_crl_st {
    atomic_uint refs;
    size_t length;
    unsigned char der[];
};
struct x509_store_st {
    SSL_CTX *ctx;
    char *file, *directory;
    X509_VERIFY_PARAM param;
    STACK_OF(X509) *roots;
    char *files[32];
    size_t file_count;
    X509_CRL *lists[32];
    size_t list_count;
};

struct x509_store_ctx_st {
    X509_STORE *store;
    SSL *ssl;
    X509 *cert;
    STACK_OF(X509) *untrusted, *chain;
    X509_VERIFY_PARAM param;
    X509_STORE_CTX_verify_cb callback;
    int depth, error, used;
};

struct verification_path {
    int64_t error, count, depth;
    bhash_tls13_der_certificate entries[32];
};

struct crl_sources {
    uintptr_t paths[32];
    bhash_tls13_der_certificate lists[32];
};
void collect_crls(const X509_STORE *store, struct crl_sources *sources);

int verify_path(X509_STORE_CTX *ctx, const struct verification_path *path);
void clear_store(X509_STORE *store);
#define COMPAT_HOST_FLAGS (X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | \
                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT)
struct evp_pkey_st {
    atomic_uint refs;
    OSSL_LIB_CTX *owner;
    int type;
    size_t ec_size;
    int rsa_size;
    size_t length;
    unsigned char *der;
    size_t der_length;
    unsigned char data[];
};

EVP_PKEY *compat_key_with_context(EVP_PKEY *key, OSSL_LIB_CTX *libctx);
EVP_PKEY *compat_mldsa_key(int type, const unsigned char *seed);
EVP_PKEY *compat_key(const unsigned char *der, size_t length);
struct rsa_options {
    const EVP_MD *digest, *mgf;
    int padding, saltlen;
};
EVP_PKEY *compat_25519_decode(const unsigned char *der, size_t length, int public_only);
int compat_25519_encode(const EVP_PKEY *key, unsigned char *der, int public_only);
EVP_PKEY *compat_ec_generate(size_t width);
EVP_PKEY *compat_ec_private(const unsigned char *der, size_t length);
EVP_PKEY *compat_ec_public(const unsigned char *point, size_t length, size_t width);
EVP_PKEY *compat_ec_spki(const unsigned char *der, size_t length);
int compat_ec_encode(const EVP_PKEY *key, unsigned char *der, int public_key);
size_t compat_ec_algorithm(unsigned char *der, size_t width);
int compat_ec_sign(const EVP_PKEY *key, unsigned char *sig, size_t *siglen, const unsigned char *digest, size_t length);
int compat_ec_verify(const EVP_PKEY *key, const unsigned char *sig, size_t siglen, const unsigned char *digest, size_t length);
size_t compat_ec_group(const char *name);
int compat_ec_derive(const EVP_PKEY *key, const EVP_PKEY *peer, unsigned char *secret, size_t *length);
EVP_PKEY *compat_rsa_generate(int bits);
int compat_digest_operation(const EVP_PKEY_CTX *ctx, int sign);
int compat_rsa_signature(const EVP_PKEY *key, const struct rsa_options *options, int sign,
                         unsigned char *signature, const unsigned char *digest, size_t length);
enum role { UNSET, CLIENT, SERVER };
int compat_check_identity(X509 *const *certs, size_t count, const EVP_PKEY *key, enum role role);
#endif
