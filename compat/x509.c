#include "internal.h"

static const unsigned char *field(const unsigned char **cursor, const unsigned char *end,
                                  int tag, size_t *length) {
    const unsigned char *p = *cursor;
    if (end - p < 2 || *p++ != tag) return NULL;
    size_t n = *p++;
    if (n >= 128) {
        size_t count = n - 128;
        if (!count || count > 4 || count > (size_t)(end - p)) return NULL;
        n = 0;
        while (count--) n = n * 256 + *p++;
    }
    if (n > (size_t)(end - p)) return NULL;
    *length = n;
    *cursor = p + n;
    return p;
}

X509 *d2i_X509(X509 **out, const unsigned char **data, long length) {
    if (!data || !*data || length <= 0) goto invalid;
    const unsigned char *end = *data;
    size_t contents;
    if (!field(&end, *data + length, 48, &contents)) goto invalid;
    size_t size = (size_t)(end - *data);
    uint64_t view[20] = {0};
    if (!bhash_compat_cert((uintptr_t)view, (uintptr_t)*data, size)) goto invalid;
    X509 *cert = malloc(sizeof(*cert) + size);
    if (!cert) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&cert->refs, 1);
    cert->version = (long)view[2] - 1;
    cert->length = size;
    memcpy(cert->der, *data, size);
    cert->issuer = (X509_NAME){cert->der + (view[6] - view[0]), view[7]};
    cert->subject = (X509_NAME){cert->der + (view[8] - view[0]), view[9]};
    cert->extensions = view[18] ? cert->der + (view[18] - view[0]) : NULL;
    cert->extensions_end = view[19] ? cert->der + (view[19] - view[0]) : NULL;
    *data = end;
    if (out) {
        X509_free(*out);
        *out = cert;
    }
    return cert;
invalid:
    compat_error(BAD_CERT);
    return NULL;
}

int i2d_X509(const X509 *cert, unsigned char **out) {
    if (!cert) return -1;
    if (out) {
        if (!*out) {
            *out = OPENSSL_malloc(cert->length);
            if (!*out) return -1;
            memcpy(*out, cert->der, cert->length);
        } else {
            memcpy(*out, cert->der, cert->length);
            *out += cert->length;
        }
    }
    return (int)cert->length;
}

int X509_up_ref(X509 *cert) {
    if (!cert) return 0;
    atomic_fetch_add(&cert->refs, 1);
    return 1;
}

void X509_free(X509 *cert) {
    if (cert && atomic_fetch_sub(&cert->refs, 1) == 1) free(cert);
}

X509_CRL *d2i_X509_CRL(X509_CRL **out, const unsigned char **data, long length) {
    if (!data || !*data || length <= 0) goto invalid;
    const unsigned char *end = *data;
    size_t size;
    const unsigned char *p = field(&end, *data + length, 48, &size);
    if (!p || end - *data > 120000) goto invalid;
    if (!field(&p, end, 48, &size) || !field(&p, end, 48, &size)) goto invalid;
    const unsigned char *signature = field(&p, end, 3, &size);
    if (!signature || size < 2 || *signature || p != end) goto invalid;
    size = (size_t)(end - *data);
    X509_CRL *crl = malloc(sizeof(*crl) + size);
    if (!crl) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&crl->refs, 1);
    crl->length = size;
    memcpy(crl->der, *data, size);
    *data = end;
    if (out) {
        X509_CRL_free(*out);
        *out = crl;
    }
    return crl;
invalid:
    compat_error(BAD_REVOCATION);
    return NULL;
}

void X509_CRL_free(X509_CRL *crl) {
    if (crl && atomic_fetch_sub(&crl->refs, 1) == 1) free(crl);
}

X509_CRL *PEM_read_bio_X509_CRL(BIO *bio, X509_CRL **out, pem_password_cb *callback, void *userdata) {
    (void)callback;
    (void)userdata;
    bhash_pem pem = bio ? bhash_pem_read(bio->native) : 0;
    X509_CRL *crl = NULL;
    if (pem) {
        const unsigned char *data = (const unsigned char *)bhash_pem_data(pem);
        const unsigned char *cursor = data;
        long length = (long)bhash_pem_length(pem);
        if (!strcmp((const char *)bhash_pem_name(pem), "X509 CRL"))
            crl = d2i_X509_CRL(NULL, &cursor, length);
        if (cursor != data + length) {
            X509_CRL_free(crl);
            crl = NULL;
        }
        bhash_pem_free(pem);
    }
    if (!crl) compat_error(BAD_REVOCATION);
    else if (out) {
        X509_CRL_free(*out);
        *out = crl;
    }
    return crl;
}

long X509_get_version(const X509 *cert) { return cert ? cert->version : -1; }
X509_NAME *X509_get_subject_name(const X509 *cert) { return cert ? (X509_NAME *)&cert->subject : NULL; }
X509_NAME *X509_get_issuer_name(const X509 *cert) { return cert ? (X509_NAME *)&cert->issuer : NULL; }

int X509_NAME_get_text_by_NID(const X509_NAME *name, int nid, char *buf, int length) {
    if (!name || nid != NID_commonName) return -1;
    const unsigned char *cursor = name->der;
    size_t size;
    const unsigned char *p = field(&cursor, name->der + name->length, 48, &size);
    if (!p) return -1;
    while (p < cursor) {
        const unsigned char *set = field(&p, cursor, 49, &size);
        if (!set) return -1;
        while (set < p) {
            const unsigned char *item = field(&set, p, 48, &size);
            if (!item) return -1;
            const unsigned char *oid = field(&item, set, 6, &size);
            if (!oid || size != 3 || memcmp(oid, "\x55\x04\x03", 3)) continue;
            if (item == set) return -1;
            const unsigned char *value = field(&item, set, *item, &size);
            if (!value) return -1;
            if (!buf) return (int)size;
            if (length <= 0) return -1;
            if (size >= (size_t)length) size = (size_t)length - 1;
            memcpy(buf, value, size);
            buf[size] = 0;
            return (int)size;
        }
    }
    return -1;
}

int X509_digest(const X509 *cert, const EVP_MD *md, unsigned char *out, unsigned int *length) {
    return cert && EVP_Digest(cert->der, cert->length, out, length, md, NULL);
}

int compat_check_identity(X509 *const *certs, size_t count, const EVP_PKEY *key, enum role role) {
    bhash_tls13_der_certificate chain[32];
    if (!key || !key->der || !count || count > 32) return compat_error(BAD_KEY);
    for (size_t i = 0; i < count; i++)
        chain[i] = (bhash_tls13_der_certificate){(uintptr_t)certs[i]->der, certs[i]->length};
    if (role != CLIENT && bhash_compat_check_key((uintptr_t)chain, count, (uintptr_t)key->der, key->der_length))
        return 1;
    if (role != SERVER && bhash_compat_check_client_key((uintptr_t)chain, count, (uintptr_t)key->der, key->der_length))
        return 1;
    return compat_error(BAD_KEY);
}

int X509_check_private_key(const X509 *cert, const EVP_PKEY *key) {
    X509 *leaf = (X509 *)cert;
    return leaf && compat_check_identity(&leaf, 1, key, UNSET);
}

const char *X509_verify_cert_error_string(long error) {
    if (error == X509_V_OK) return "ok";
    if (error == X509_V_ERR_CERT_SIGNATURE_FAILURE) return "certificate signature failure";
    if (error == X509_V_ERR_CERT_NOT_YET_VALID) return "certificate is not yet valid";
    if (error == X509_V_ERR_CERT_HAS_EXPIRED) return "certificate has expired";
    if (error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) return "unable to get local issuer certificate";
    if (error == X509_V_ERR_CERT_CHAIN_TOO_LONG) return "certificate chain too long";
    if (error == X509_V_ERR_UNABLE_TO_GET_CRL) return "unable to get certificate CRL";
    if (error == X509_V_ERR_CERT_REVOKED) return "certificate revoked";
    if (error == X509_V_ERR_OCSP_VERIFY_NEEDED) return "OCSP response required";
    if (error == X509_V_ERR_OCSP_VERIFY_FAILED) return "OCSP verification failed";
    if (error == X509_V_ERR_HOSTNAME_MISMATCH) return "hostname mismatch";
    if (error == X509_V_ERR_IP_ADDRESS_MISMATCH) return "IP address mismatch";
    if (error == X509_V_ERR_APPLICATION_VERIFICATION) return "application verification failure";
    return "unspecified certificate verification error";
}

X509 *PEM_read_bio_X509(BIO *bio, X509 **out, pem_password_cb *callback, void *userdata) {
    (void)callback;
    (void)userdata;
    bhash_pem pem = bio ? bhash_pem_read(bio->native) : 0;
    X509 *cert = NULL;
    if (pem) {
        const unsigned char *data = (const unsigned char *)bhash_pem_data(pem);
        const unsigned char *cursor = data;
        long length = (long)bhash_pem_length(pem);
        if (!strcmp((const char *)bhash_pem_name(pem), "CERTIFICATE"))
            cert = d2i_X509(NULL, &cursor, length);
        if (cursor != data + length) {
            X509_free(cert);
            cert = NULL;
        }
        bhash_pem_free(pem);
    }
    if (!cert) compat_error(BAD_CERT);
    else if (out) {
        X509_free(*out);
        *out = cert;
    }
    return cert;
}

EVP_PKEY *PEM_read_bio_PrivateKey(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    (void)callback;
    (void)userdata;
    bhash_pem pem = bio ? bhash_pem_read(bio->native) : 0;
    EVP_PKEY *key = NULL;
    if (pem) {
        const char *label = (const char *)bhash_pem_name(pem);
        const char *header = (const char *)bhash_pem_header(pem);
        unsigned char *data = (unsigned char *)bhash_pem_data(pem);
        size_t length = bhash_pem_length(pem);
        if ((!header || !*header) && (!strcmp(label, "PRIVATE KEY") ||
            !strcmp(label, "EC PRIVATE KEY") || !strcmp(label, "RSA PRIVATE KEY")))
            key = compat_key(data, length);
        compat_clear(data, length);
        bhash_pem_free(pem);
    }
    if (!key) compat_error(BAD_KEY);
    else if (out) {
        EVP_PKEY_free(*out);
        *out = key;
    }
    return key;
}
