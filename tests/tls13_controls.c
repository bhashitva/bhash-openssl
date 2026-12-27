#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int open_loopback(int port);
int accept_loopback(int listener);
void close_loopback(int fd);

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "TLS control check failed at line %d: %s\n", __LINE__, #condition); \
    exit(1); \
} } while (0)

static time_t deadline;

static void retry(SSL *ssl, int result) {
    int error = SSL_get_error(ssl, result);
    CHECK(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE);
    CHECK(time(NULL) < deadline);
}

static SSL *connect_peer(int fd, int server, const char *suite) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_ciphersuites(ctx, suite));
    if (server) {
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-chain.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM));
    } else {
        CHECK(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    CHECK(ssl && SSL_set_fd(ssl, fd));
    if (!server) CHECK(SSL_set1_host(ssl, "server.example.test"));
    unsigned char byte;
    CHECK(SSL_export_keying_material(ssl, &byte, 1, "test", 4, NULL, 0, 0) <= 0);
    int result;
    while ((result = server ? SSL_accept(ssl) : SSL_connect(ssl)) != 1) retry(ssl, result);
    CHECK(SSL_version(ssl) == TLS1_3_VERSION);
    CHECK(SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
    CHECK(!SSL_export_keying_material_early(ssl, &byte, 1, "test", 4, NULL, 0));
    return ssl;
}

static void send_data(SSL *ssl, const unsigned char *data, int length) {
    int result;
    while ((result = SSL_write(ssl, data, length)) <= 0) retry(ssl, result);
    CHECK(result == length && SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
}

static void receive_data(SSL *ssl, const unsigned char *expected, int length) {
    unsigned char block[1024];
    while (length) {
        int count = length < (int)sizeof(block) ? length : (int)sizeof(block);
        int result = SSL_read(ssl, block, count);
        if (result <= 0) {
            retry(ssl, result);
            continue;
        }
        CHECK(!memcmp(block, expected, (size_t)result));
        expected += result;
        length -= result;
    }
}

static void update(SSL *ssl, int request, int explicit_handshake) {
    CHECK(SSL_key_update(ssl, request) && SSL_get_key_update_type(ssl) == request);
    if (explicit_handshake) {
        int result;
        while ((result = SSL_do_handshake(ssl)) != 1) retry(ssl, result);
        CHECK(SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
    }
}

static void exercise(SSL *ssl, int server, const char *suite) {
    char label[249];
    unsigned char context[513], key[255 * 48], after[97], empty[97];
    for (size_t i = 0; i < sizeof(label); i++) label[i] = (char)i;
    for (size_t i = 0; i < sizeof(context); i++) context[i] = (unsigned char)(i % 251);
    int length = 255 * (strstr(suite, "SHA384") ? 48 : 32);
    CHECK(SSL_export_keying_material(ssl, key, length, label, sizeof(label), context, sizeof(context), 1));
    CHECK(SSL_export_keying_material(ssl, after, sizeof(after), "test", 4, context, sizeof(context), 0));
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, NULL, 0, 1));
    CHECK(!memcmp(after, empty, sizeof(empty)));
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, context, sizeof(context), 1));
    CHECK(memcmp(after, empty, sizeof(empty)));

    // The first client record follows an explicit update. The server replies
    // on its new sending key and then requests an update via the next write.
    if (server) {
        receive_data(ssl, key, length);
        send_data(ssl, after, sizeof(after));
        update(ssl, SSL_KEY_UPDATE_REQUESTED, 0);
        send_data(ssl, empty, sizeof(empty));
        receive_data(ssl, empty, sizeof(empty));
        receive_data(ssl, after, sizeof(after));
    } else {
        update(ssl, SSL_KEY_UPDATE_REQUESTED, 1);
        send_data(ssl, key, length);
        receive_data(ssl, after, sizeof(after));
        receive_data(ssl, empty, sizeof(empty));
        send_data(ssl, empty, sizeof(empty));
        update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED, 0);
        send_data(ssl, after, sizeof(after));
    }
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, NULL, 0, 0));
    CHECK(!memcmp(after, empty, sizeof(empty)));
    int result;
    while ((result = SSL_shutdown(ssl)) != 1) {
        if (result < 0) retry(ssl, result);
        CHECK(time(NULL) < deadline);
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int port = atoi(argv[1]);
    int listener = open_loopback(port);
    CHECK(listener >= 0);
    int server = !port;
    int fd = server ? accept_loopback(listener) : listener;
    CHECK(fd >= 0);
    if (server) close_loopback(listener);
    deadline = time(NULL) + 10;
    SSL *ssl = connect_peer(fd, server, argv[2]);
    exercise(ssl, server, argv[2]);
    SSL_free(ssl);
    close_loopback(fd);
    printf("TLS 1.3 %s %s key updates and exporters passed\n", argv[2], server ? "server" : "client");
    return 0;
}
