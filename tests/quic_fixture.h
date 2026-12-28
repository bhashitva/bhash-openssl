static size_t fixture(const char *name, unsigned char *data, size_t capacity) {
#ifdef _WIN32
    FILE *file = NULL;
    assert(!fopen_s(&file, name, "rb"));
#else
    FILE *file = fopen(name, "rb");
#endif
    assert(file);
    size_t size = fread(data, 1, capacity, file);
    assert(size && !ferror(file) && feof(file));
    fclose(file);
    return size;
}

static bhash_quic server_new(int rsa, int group) {
    unsigned char leaf[8192], issuer[8192], key[8192];
    bhash_tls13_der_certificate chain[] = {
        {(uintptr_t)leaf, fixture(rsa ? "compat-site.der" : "compat-leaf.der", leaf, sizeof(leaf))},
        {(uintptr_t)issuer, fixture("compat-issuer.der", issuer, sizeof(issuer))}
    };
    bhash_bio view = bhash_bio_new_view((uintptr_t)key,
        fixture(rsa ? "compat-site.key" : "compat-key.pem", key, sizeof(key)));
    bhash_pem pem = bhash_pem_read(view);
    assert(pem);
    int count = 2;
#ifndef _WIN32
    if (rsa) count = 1;
#endif
    bhash_quic peer = group != BHASH_TLS13_X25519
        ? bhash_quic_server_new_ex((uintptr_t)chain, count, bhash_pem_data(pem), bhash_pem_length(pem),
                                  (uintptr_t)"bhash-test", 10, group)
        : bhash_quic_server_new((uintptr_t)chain, count, bhash_pem_data(pem), bhash_pem_length(pem),
                               (uintptr_t)"bhash-test", 10);
    bhash_pem_free(pem);
    bhash_bio_free(view);
    return peer;
}

static bhash_quic client_new(const char *host, int group) {
    bhash_quic peer = group != BHASH_TLS13_X25519
        ? bhash_quic_client_new_ex((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host, strlen(host),
                                  (uintptr_t)"bhash-test", 10, group)
        : bhash_quic_client_new((uintptr_t)"compat-ca.pem", 0, (uintptr_t)host, strlen(host),
                               (uintptr_t)"bhash-test", 10);
    assert(peer);
    return peer;
}
