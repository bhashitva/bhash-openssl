#include "internal.h"

int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM *param, const char *name, size_t length) {
    if (!param || param->locked) return compat_error(BAD_CONFIGURATION);
    if (!name && length) return compat_error(BAD_ARGUMENT);
    if (name && !length) length = strlen(name);
    if (length && (length >= sizeof(param->host) || !bhash_compat_dns((uintptr_t)name, length)))
        return compat_error(BAD_ARGUMENT);
    if (length) memmove(param->host, name, length);
    param->host[length] = 0;
    return 1;
}

int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM *param, const unsigned char *ip, size_t length) {
    if (!param || param->locked) return compat_error(BAD_CONFIGURATION);
    if (length && (!ip || (length != 4 && length != 16))) return compat_error(BAD_ARGUMENT);
    if (length) memmove(param->ip, ip, length);
    param->ip_length = length;
    return 1;
}

static size_t parse_ip(const char *text, unsigned char *ip) {
    return text ? (size_t)bhash_compat_ip((uintptr_t)text, strlen(text), (uintptr_t)ip) : 0;
}

int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM *param, const char *text) {
    unsigned char ip[16];
    size_t length = parse_ip(text, ip);
    if (!length) return compat_error(BAD_ARGUMENT);
    return X509_VERIFY_PARAM_set1_ip(param, ip, length);
}

void X509_VERIFY_PARAM_set_hostflags(X509_VERIFY_PARAM *param, unsigned int flags) {
    if (param && !param->locked) param->flags = flags;
}

unsigned int X509_VERIFY_PARAM_get_hostflags(const X509_VERIFY_PARAM *param) {
    return param ? param->flags : 0;
}

char *X509_VERIFY_PARAM_get0_peername(const X509_VERIFY_PARAM *param) {
    return param && param->authenticated && param->peername[0] ? (char *)param->peername : NULL;
}

int SSL_set1_host(SSL *ssl, const char *name) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (!param || param->locked) return compat_error(BAD_CONFIGURATION);
    param->host[0] = 0;
    param->ip_length = 0;
    unsigned char ip[16];
    size_t length = parse_ip(name, ip);
    if (length) return X509_VERIFY_PARAM_set1_ip(param, ip, length);
    return X509_VERIFY_PARAM_set1_host(param, name, 0);
}

void SSL_set_hostflags(SSL *ssl, unsigned int flags) {
    X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl), flags);
}

const char *SSL_get0_peername(SSL *ssl) {
    return X509_VERIFY_PARAM_get0_peername(SSL_get0_param(ssl));
}

int X509_check_host(X509 *cert, const char *name, size_t length, unsigned int flags, char **peername) {
    if (peername) *peername = NULL;
    if (!cert || (flags & ~COMPAT_HOST_FLAGS)) return -1;
    if (!name) return -2;
    if (!length) length = strlen(name);
    if (length > 253 || !bhash_compat_dns((uintptr_t)name, length)) return -2;
    char match[254];
    if (!bhash_compat_san((uintptr_t)cert->extensions, (uintptr_t)cert->extensions_end,
                         (uintptr_t)name, length, 130, flags & X509_CHECK_FLAG_NO_WILDCARDS,
                         peername ? (uintptr_t)match : 0)) return 0;
    if (peername) {
        size_t size = strlen(match) + 1;
        *peername = OPENSSL_malloc(size);
        if (!*peername) return -1;
        memcpy(*peername, match, size);
    }
    return 1;
}

int X509_check_ip(X509 *cert, const unsigned char *ip, size_t length, unsigned int flags) {
    (void)flags;
    if (!cert) return -1;
    if (!ip || (length != 4 && length != 16)) return -2;
    return (int)bhash_compat_san((uintptr_t)cert->extensions, (uintptr_t)cert->extensions_end,
                                (uintptr_t)ip, length, 135, 0, 0);
}

int X509_check_ip_asc(X509 *cert, const char *text, unsigned int flags) {
    unsigned char ip[16];
    size_t length = parse_ip(text, ip);
    return X509_check_ip(cert, ip, length, flags);
}
