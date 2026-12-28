#ifndef BHASH_OPENSSL_SSL_H
#define BHASH_OPENSSL_SSL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <time.h>
#ifndef _WIN32
#include <sys/time.h>
#endif
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#define TLS1_2_VERSION 0x0303
#define TLS1_3_VERSION 0x0304
#define DTLS1_2_VERSION 0xFEFD
#define SSL_FILETYPE_PEM X509_FILETYPE_PEM
#define SSL_FILETYPE_ASN1 X509_FILETYPE_ASN1
#define SSL_VERIFY_NONE 0
#define SSL_VERIFY_PEER 1
#define SSL_VERIFY_FAIL_IF_NO_PEER_CERT 2
#define SSL_VERIFY_CLIENT_ONCE 4
#define SSL_VERIFY_POST_HANDSHAKE 8
#define SSL_KEY_UPDATE_NONE -1
#define SSL_KEY_UPDATE_NOT_REQUESTED 0
#define SSL_KEY_UPDATE_REQUESTED 1

#define SSL_ERROR_NONE 0
#define SSL_ERROR_SSL 1
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_SYSCALL 5
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_READ_EARLY_DATA_ERROR 0
#define SSL_READ_EARLY_DATA_SUCCESS 1
#define SSL_READ_EARLY_DATA_FINISH 2
#define SSL_EARLY_DATA_NOT_SENT 0
#define SSL_EARLY_DATA_REJECTED 1
#define SSL_EARLY_DATA_ACCEPTED 2
#define SSL_SESS_CACHE_OFF 0x0000
#define SSL_SESS_CACHE_CLIENT 0x0001
#define SSL_SESS_CACHE_SERVER 0x0002
#define SSL_SESS_CACHE_BOTH (SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER)
#define SSL_SESS_CACHE_NO_AUTO_CLEAR 0x0080
#define SSL_SESS_CACHE_NO_INTERNAL_LOOKUP 0x0100
#define SSL_SESS_CACHE_NO_INTERNAL_STORE 0x0200
#define SSL_SESS_CACHE_NO_INTERNAL (SSL_SESS_CACHE_NO_INTERNAL_LOOKUP | SSL_SESS_CACHE_NO_INTERNAL_STORE)
#define SSL_MAX_SSL_SESSION_ID_LENGTH 32
#define SSL_OP_NO_TICKET UINT64_C(0x4000)

#define SSL_SENT_SHUTDOWN 1
#define SSL_RECEIVED_SHUTDOWN 2
#define SSL_TLSEXT_ERR_OK 0
#define SSL_TLSEXT_ERR_ALERT_WARNING 1
#define SSL_TLSEXT_ERR_ALERT_FATAL 2
#define SSL_TLSEXT_ERR_NOACK 3
#define TLSEXT_NAMETYPE_host_name 0
#define TLSEXT_STATUSTYPE_ocsp 1
#define SSL_AD_BAD_CERTIFICATE_STATUS_RESPONSE 113
#define SSL_AD_UNRECOGNIZED_NAME 112
#define SSL_AD_INTERNAL_ERROR 80
#define SSL_AD_HANDSHAKE_FAILURE 40
#define OPENSSL_NPN_NEGOTIATED 1
#define OPENSSL_NPN_NO_OVERLAP 2

typedef int (*SSL_verify_cb)(int ok, X509_STORE_CTX *store);
typedef int (*SSL_CTX_alpn_select_cb_func)(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in, unsigned int inlen, void *arg);

const SSL_METHOD *TLS_method(void);
struct timeval;
const SSL_METHOD *DTLS_method(void);
const SSL_METHOD *DTLS_client_method(void);
const SSL_METHOD *DTLS_server_method(void);
int SSL_is_dtls(const SSL *ssl);
long SSL_set_mtu(SSL *ssl, long mtu);
size_t DTLS_get_data_mtu(const SSL *ssl);
int DTLSv1_get_timeout(SSL *ssl, struct timeval *tv);
int DTLSv1_handle_timeout(SSL *ssl);
const SSL_METHOD *OSSL_QUIC_client_method(void);
const SSL_METHOD *OSSL_QUIC_server_method(void);
#define SSL_ACCEPT_CONNECTION_NO_BLOCK (1UL << 0)
#define SSL_ACCEPT_STREAM_NO_BLOCK (1U << 0)
#define SSL_DEFAULT_STREAM_MODE_NONE 0
#define SSL_DEFAULT_STREAM_MODE_AUTO_BIDI 1
#define SSL_DEFAULT_STREAM_MODE_AUTO_UNI 2
#define SSL_STREAM_FLAG_UNI (1U << 0)
#define SSL_STREAM_FLAG_NO_BLOCK (1U << 1)
#define SSL_STREAM_FLAG_ADVANCE (1U << 2)
#define SSL_STREAM_TYPE_NONE 0
#define SSL_STREAM_TYPE_READ (1U << 0)
#define SSL_STREAM_TYPE_WRITE (1U << 1)
#define SSL_STREAM_TYPE_BIDI (SSL_STREAM_TYPE_READ | SSL_STREAM_TYPE_WRITE)
#define SSL_INCOMING_STREAM_POLICY_AUTO 0
#define SSL_INCOMING_STREAM_POLICY_ACCEPT 1
#define SSL_INCOMING_STREAM_POLICY_REJECT 2
#define SSL_STREAM_STATE_NONE 0
#define SSL_STREAM_STATE_OK 1
#define SSL_STREAM_STATE_WRONG_DIR 2
#define SSL_STREAM_STATE_FINISHED 3
#define SSL_STREAM_STATE_RESET_LOCAL 4
#define SSL_STREAM_STATE_RESET_REMOTE 5
#define SSL_STREAM_STATE_CONN_CLOSED 6
typedef struct ssl_stream_reset_args_st {
    uint64_t quic_error_code;
} SSL_STREAM_RESET_ARGS;
SSL *SSL_new_listener(SSL_CTX *ctx, uint64_t flags);
int SSL_is_listener(SSL *ssl);
SSL *SSL_get0_listener(SSL *ssl);
int SSL_listen(SSL *ssl);
SSL *SSL_accept_connection(SSL *ssl, uint64_t flags);
size_t SSL_get_accept_connection_queue_len(SSL *ssl);
int SSL_is_connection(SSL *ssl);
SSL *SSL_get0_connection(SSL *ssl);
int SSL_set_default_stream_mode(SSL *ssl, uint32_t mode);
int SSL_set_incoming_stream_policy(SSL *ssl, int policy, uint64_t app_error_code);
SSL *SSL_new_stream(SSL *ssl, uint64_t flags);
SSL *SSL_accept_stream(SSL *ssl, uint64_t flags);
size_t SSL_get_accept_stream_queue_len(SSL *ssl);
uint64_t SSL_get_stream_id(SSL *ssl);
int SSL_get_stream_type(SSL *ssl);
int SSL_is_stream_local(SSL *ssl);
int SSL_stream_conclude(SSL *ssl, uint64_t flags);
int SSL_stream_reset(SSL *ssl, const SSL_STREAM_RESET_ARGS *args, size_t args_len);
int SSL_get_stream_read_state(SSL *ssl);
int SSL_get_stream_write_state(SSL *ssl);
int SSL_get_stream_read_error_code(SSL *ssl, uint64_t *app_error_code);
int SSL_get_stream_write_error_code(SSL *ssl, uint64_t *app_error_code);
int SSL_is_quic(const SSL *ssl);
int SSL_set1_initial_peer_addr(SSL *ssl, const BIO_ADDR *addr);
/* Bhash extensions. The application owns the UDP descriptors. */
int SSL_bhash_quic_probe(SSL *ssl, int fd, const BIO_ADDR *peer);
int SSL_bhash_quic_migrate(SSL *ssl);
int SSL_bhash_quic_path_status(const SSL *ssl);
int SSL_bhash_quic_get_peer_addr(const SSL *ssl, BIO_ADDR *peer);
int SSL_set_blocking_mode(SSL *ssl, int blocking);
int SSL_get_blocking_mode(SSL *ssl);
struct timeval;
int SSL_get_event_timeout(SSL *ssl, struct timeval *tv, int *is_infinite);
int SSL_handle_events(SSL *ssl);
int SSL_net_read_desired(SSL *ssl);
int SSL_net_write_desired(SSL *ssl);
const SSL_METHOD *TLS_client_method(void);
const SSL_METHOD *TLS_server_method(void);
SSL_CTX *SSL_CTX_new(const SSL_METHOD *method);
void SSL_CTX_free(SSL_CTX *ctx);
int SSL_CTX_up_ref(SSL_CTX *ctx);
uint64_t SSL_CTX_set_options(SSL_CTX *ctx, uint64_t options);
uint64_t SSL_CTX_clear_options(SSL_CTX *ctx, uint64_t options);
uint64_t SSL_CTX_get_options(const SSL_CTX *ctx);
uint64_t SSL_set_options(SSL *ssl, uint64_t options);
uint64_t SSL_clear_options(SSL *ssl, uint64_t options);
uint64_t SSL_get_options(const SSL *ssl);
int SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version);
int SSL_CTX_set_max_proto_version(SSL_CTX *ctx, int version);
int SSL_CTX_get_min_proto_version(const SSL_CTX *ctx);
int SSL_CTX_get_max_proto_version(const SSL_CTX *ctx);
int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *names);
int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *suites);
int SSL_CTX_set1_groups_list(SSL_CTX *ctx, const char *groups);
const char *SSL_get0_group_name(SSL *ssl);
int SSL_CTX_set_max_early_data(SSL_CTX *ctx, uint32_t limit);
uint32_t SSL_CTX_get_max_early_data(const SSL_CTX *ctx);
int SSL_set_max_early_data(SSL *ssl, uint32_t limit);
uint32_t SSL_get_max_early_data(const SSL *ssl);
int SSL_write_early_data(SSL *ssl, const void *buf, size_t length, size_t *written);
int SSL_read_early_data(SSL *ssl, void *buf, size_t length, size_t *readbytes);
int SSL_get_early_data_status(const SSL *ssl);
typedef int (*SSL_new_session_cb)(SSL *, SSL_SESSION *);
typedef void (*SSL_remove_session_cb)(SSL_CTX *, SSL_SESSION *);
typedef SSL_SESSION *(*SSL_get_session_cb)(SSL *, const unsigned char *, int, int *);

void SSL_CTX_sess_set_new_cb(SSL_CTX *ctx, SSL_new_session_cb callback);
void SSL_CTX_sess_set_remove_cb(SSL_CTX *ctx, SSL_remove_session_cb callback);
void SSL_CTX_sess_set_get_cb(SSL_CTX *ctx, SSL_get_session_cb callback);
SSL_new_session_cb SSL_CTX_sess_get_new_cb(SSL_CTX *ctx);
SSL_remove_session_cb SSL_CTX_sess_get_remove_cb(SSL_CTX *ctx);
SSL_get_session_cb SSL_CTX_sess_get_get_cb(SSL_CTX *ctx);
long SSL_CTX_set_session_cache_mode(SSL_CTX *ctx, long mode);
long SSL_CTX_get_session_cache_mode(const SSL_CTX *ctx);
long SSL_CTX_sess_number(const SSL_CTX *ctx);
int SSL_CTX_add_session(SSL_CTX *ctx, SSL_SESSION *session);
int SSL_CTX_remove_session(SSL_CTX *ctx, SSL_SESSION *session);
void SSL_CTX_flush_sessions(SSL_CTX *ctx, long time);
void SSL_CTX_flush_sessions_ex(SSL_CTX *ctx, time_t time);
const unsigned char *SSL_SESSION_get_id(const SSL_SESSION *session, unsigned int *length);
SSL_SESSION *SSL_get_session(const SSL *ssl);
#define SSL_get0_session SSL_get_session
SSL_SESSION *SSL_get1_session(SSL *ssl);
int SSL_set_session(SSL *ssl, SSL_SESSION *session);
int SSL_session_reused(const SSL *ssl);
int SSL_SESSION_up_ref(SSL_SESSION *session);
void SSL_SESSION_free(SSL_SESSION *session);
int SSL_SESSION_is_resumable(const SSL_SESSION *session);
int SSL_SESSION_has_ticket(const SSL_SESSION *session);
void SSL_SESSION_get0_ticket(const SSL_SESSION *session, const unsigned char **ticket, size_t *length);
unsigned long SSL_SESSION_get_ticket_lifetime_hint(const SSL_SESSION *session);
uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION *session);
int SSL_SESSION_get_protocol_version(const SSL_SESSION *session);
X509 *SSL_SESSION_get0_peer(SSL_SESSION *session);
void SSL_SESSION_get0_alpn_selected(const SSL_SESSION *session, const unsigned char **data, size_t *length);
void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb callback);
void SSL_CTX_set_post_handshake_auth(SSL_CTX *ctx, int val);
void SSL_set_post_handshake_auth(SSL *ssl, int val);
int SSL_verify_client_post_handshake(SSL *ssl);
SSL_verify_cb SSL_CTX_get_verify_callback(const SSL_CTX *ctx);
int SSL_CTX_get_verify_mode(const SSL_CTX *ctx);
void SSL_CTX_set_verify_depth(SSL_CTX *ctx, int depth);
int SSL_CTX_get_verify_depth(const SSL_CTX *ctx);
int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *file, const char *directory);
int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx);
X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *ctx);
X509_VERIFY_PARAM *SSL_CTX_get0_param(SSL_CTX *ctx);
int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *cert);
int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *key);
int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *path, int type);
int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *path);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *path, int type);
int SSL_CTX_check_private_key(const SSL_CTX *ctx);
long SSL_CTX_set_tlsext_servername_callback(SSL_CTX *ctx, int (*callback)(SSL *, int *, void *));
long SSL_CTX_set_tlsext_servername_arg(SSL_CTX *ctx, void *arg);
long SSL_CTX_set_tlsext_status_cb(SSL_CTX *ctx, int (*callback)(SSL *, void *));
long SSL_CTX_get_tlsext_status_cb(SSL_CTX *ctx, int (**callback)(SSL *, void *));
long SSL_CTX_set_tlsext_status_arg(SSL_CTX *ctx, void *arg);
long SSL_CTX_get_tlsext_status_arg(SSL_CTX *ctx, void **arg);
long SSL_CTX_set_tlsext_status_type(SSL_CTX *ctx, int type);
long SSL_CTX_get_tlsext_status_type(SSL_CTX *ctx);
/* Bhash extensions for a complete set of DER responses, in leaf-first order. */
int bhash_SSL_CTX_set_ocsp_staple_files(SSL_CTX *ctx, const char *const *files, size_t count);
int bhash_SSL_CTX_set_peer_ocsp_files(SSL_CTX *ctx, const char *const *files, size_t count);
int bhash_SSL_CTX_require_ocsp_staple(SSL_CTX *ctx, int required);
int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *protos, unsigned int length);
void SSL_CTX_set_alpn_select_cb(SSL_CTX *ctx, SSL_CTX_alpn_select_cb_func callback, void *arg);
int SSL_select_next_proto(unsigned char **out, unsigned char *outlen,
    const unsigned char *server, unsigned int serverlen, const unsigned char *client, unsigned int clientlen);

SSL *SSL_new(SSL_CTX *ctx);
int SSL_up_ref(SSL *ssl);
void SSL_free(SSL *ssl);
SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl);
SSL_CTX *SSL_set_SSL_CTX(SSL *ssl, SSL_CTX *ctx);
void SSL_set_verify(SSL *ssl, int mode, SSL_verify_cb callback);
SSL_verify_cb SSL_get_verify_callback(const SSL *ssl);
int SSL_get_ex_data_X509_STORE_CTX_idx(void);
int SSL_get_verify_mode(const SSL *ssl);
void SSL_set_verify_depth(SSL *ssl, int depth);
int SSL_get_verify_depth(const SSL *ssl);
void SSL_set_bio(SSL *ssl, BIO *read_bio, BIO *write_bio);
void SSL_set0_rbio(SSL *ssl, BIO *read_bio);
void SSL_set0_wbio(SSL *ssl, BIO *write_bio);
BIO *SSL_get_rbio(const SSL *ssl);
BIO *SSL_get_wbio(const SSL *ssl);
int SSL_set_fd(SSL *ssl, int fd);
int SSL_get_fd(const SSL *ssl);
int SSL_set1_host(SSL *ssl, const char *name);
X509_VERIFY_PARAM *SSL_get0_param(SSL *ssl);
void SSL_set_hostflags(SSL *ssl, unsigned int flags);
const char *SSL_get0_peername(SSL *ssl);
int SSL_set_tlsext_host_name(SSL *ssl, const char *name);
const char *SSL_get_servername(const SSL *ssl, int type);
int SSL_get_servername_type(const SSL *ssl);
X509 *SSL_get_certificate(const SSL *ssl);
long SSL_set_tlsext_status_type(SSL *ssl, int type);
long SSL_get_tlsext_status_type(const SSL *ssl);
long SSL_set_tlsext_status_ocsp_resp(SSL *ssl, unsigned char *response, int length);
long SSL_get_tlsext_status_ocsp_resp(const SSL *ssl, unsigned char **response);
int SSL_set_alpn_protos(SSL *ssl, const unsigned char *protos, unsigned int length);
void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *length);
void SSL_set_connect_state(SSL *ssl);
void SSL_set_accept_state(SSL *ssl);
int SSL_connect(SSL *ssl);
int SSL_accept(SSL *ssl);
int SSL_do_handshake(SSL *ssl);
int SSL_key_update(SSL *ssl, int updatetype);
int SSL_get_key_update_type(const SSL *ssl);
int SSL_export_keying_material(SSL *ssl, unsigned char *out, size_t olen,
                               const char *label, size_t llen, const unsigned char *context,
                               size_t contextlen, int use_context);
int SSL_export_keying_material_early(SSL *ssl, unsigned char *out, size_t olen,
                                     const char *label, size_t llen, const unsigned char *context,
                                     size_t contextlen);
int SSL_is_init_finished(const SSL *ssl);
int SSL_get_error(const SSL *ssl, int result);
int SSL_read(SSL *ssl, void *buf, int length);
int SSL_peek(SSL *ssl, void *buf, int length);
int SSL_write(SSL *ssl, const void *buf, int length);
int SSL_read_ex(SSL *ssl, void *buf, size_t length, size_t *readbytes);
int SSL_peek_ex(SSL *ssl, void *buf, size_t length, size_t *readbytes);
int SSL_write_ex(SSL *ssl, const void *buf, size_t length, size_t *written);
int SSL_pending(const SSL *ssl);
int SSL_shutdown(SSL *ssl);
int SSL_get_shutdown(const SSL *ssl);
int SSL_version(const SSL *ssl);
const char *SSL_get_version(const SSL *ssl);
const SSL_CIPHER *SSL_get_current_cipher(const SSL *ssl);
const char *SSL_CIPHER_get_name(const SSL_CIPHER *cipher);
#define SSL_get_cipher_name(ssl) SSL_CIPHER_get_name(SSL_get_current_cipher(ssl))
#define SSL_get_cipher(ssl) SSL_get_cipher_name(ssl)
long SSL_get_verify_result(const SSL *ssl);
X509 *SSL_get1_peer_certificate(const SSL *ssl);
X509 *SSL_get0_peer_certificate(const SSL *ssl);
STACK_OF(X509) *SSL_get_peer_cert_chain(const SSL *ssl);
STACK_OF(X509) *SSL_get0_verified_chain(const SSL *ssl);
#define SSL_get_peer_certificate SSL_get1_peer_certificate

#ifdef __cplusplus
}
#endif
#endif
