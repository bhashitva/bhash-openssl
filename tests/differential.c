#include "bhashopenssl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

static void compare_read(bhash_bio actual, BIO *reference, int count)
{
    unsigned char expected[513], bytes[513];
    assert(count <= (int)sizeof(bytes));
    int expected_count = BIO_read(reference, expected, count);
    int64_t result = bhash_bio_read(actual, (uintptr_t)bytes, count);
    if (result != expected_count) {
        fprintf(stderr, "BIO read mismatch (requested %d, OpenSSL %d, Bhash %lld)\n",
                count, expected_count, (long long)result);
        abort();
    }
    if (result > 0)
        assert(memcmp(bytes, expected, (size_t)result) == 0);
    assert(bhash_bio_pending(actual) == (int64_t)BIO_ctrl_pending(reference));
}

static void compare_bio(void)
{
    unsigned char input[513];
    for (size_t i = 0; i < sizeof(input); i++)
        input[i] = (unsigned char)(i * 29);
    bhash_bio actual = bhash_bio_new();
    BIO *reference = BIO_new(BIO_s_mem());
    assert(actual && reference);
    compare_read(actual, reference, 0);
    compare_read(actual, reference, 5);
    for (int i = 1; i <= 256; i++) {
        int count = (i * 37) % 507 + 1;
        assert(bhash_bio_write(actual, (uintptr_t)input, count) == BIO_write(reference, input, count));
        compare_read(actual, reference, i % 7 == 0 ? 513 : count / 2);
        if (i % 11 == 0)
            assert(bhash_bio_reset(actual) == BIO_reset(reference));
    }
    assert(bhash_bio_reset(actual) == BIO_reset(reference));
    assert(bhash_bio_set_eof(actual, -9) == BIO_set_mem_eof_return(reference, -9));
    compare_read(actual, reference, 5);
    assert(bhash_bio_set_eof(actual, 0) == BIO_set_mem_eof_return(reference, 0));
    compare_read(actual, reference, 5);
    bhash_bio_free(actual);
    BIO_free(reference);

    actual = bhash_bio_new_view((uintptr_t)input, sizeof(input));
    reference = BIO_new_mem_buf(input, sizeof(input));
    assert(actual && reference);
    compare_read(actual, reference, 19);
    input[19] = 121;
    compare_read(actual, reference, 1);
    assert(bhash_bio_write(actual, (uintptr_t)input, 1) == BIO_write(reference, input, 1));
    compare_read(actual, reference, 513);
    compare_read(actual, reference, 513);
    assert(bhash_bio_reset(actual) == BIO_reset(reference));
    compare_read(actual, reference, 513);
    bhash_bio_free(actual);
    BIO_free(reference);
}

static void compare_pem(const char *description, const char *input, int size, int blocks)
{
    bhash_bio actual = bhash_bio_new_view((uintptr_t)input, size);
    BIO *reference = BIO_new_mem_buf(input, size);
    assert(actual && reference);
    for (int block = 0; block <= blocks; block++) {
        char *name = NULL, *header = NULL;
        unsigned char *data = NULL;
        long size_out = 0;
        int ok = PEM_read_bio(reference, &name, &header, &data, &size_out);
        bhash_pem pem = bhash_pem_read(actual);
        if (ok != (block < blocks) || ok != (pem != 0) ||
            bhash_bio_pending(actual) != (int64_t)BIO_ctrl_pending(reference)) {
            fprintf(stderr, "PEM mismatch for %s at block %d (OpenSSL %d, Bhash %d, pending %zu/%lld)\n",
                    description, block, ok, pem != 0, BIO_ctrl_pending(reference),
                    (long long)bhash_bio_pending(actual));
            abort();
        }
        if (ok) {
            assert(strcmp(name, (const char *)bhash_pem_name(pem)) == 0);
            assert(strcmp(header, (const char *)bhash_pem_header(pem)) == 0);
            assert(size_out == bhash_pem_length(pem));
            assert(memcmp(data, (const void *)bhash_pem_data(pem), (size_t)size_out) == 0);
        }
        bhash_pem_free(pem);
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        ERR_clear_error();
    }
    bhash_bio_free(actual);
    BIO_free(reference);
}

int main(void)
{
    assert(OPENSSL_version_major() == 3 && OPENSSL_version_minor() == 5);
    compare_bio();
    const struct {
        const char *name;
        const char *text;
        int blocks;
    } cases[] = {
        {"empty input", "", 0},
        {"preamble and consecutive blocks",
         "note\n-----BEGIN DATA-----\nAAE=\n-----END DATA-----\n\n"
         "-----BEGIN OTHER ITEM-----\nAAEC/w==\n-----END OTHER ITEM-----\ntrailer\n", 2},
        {"BOM, CRLF, trailing whitespace and no final newline",
         "\xef\xbb\xbf" "-----BEGIN DATA----- \t\r\nQQ==  \r\n-----END DATA-----", 1},
        {"legacy header",
         "-----BEGIN DATA-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: TEST,1234 \r\n\r\n"
         "AAEC/w==\r\n-----END DATA-----\r\n", 1},
        {"mismatched label", "-----BEGIN DATA-----\nQQ==\n-----END ELSE-----\n", 0},
        {"invalid base64", "-----BEGIN DATA-----\n!Q==\n-----END DATA-----\n", 0},
        {"incomplete base64", "-----BEGIN DATA-----\nQQ=\n-----END DATA-----\n", 0},
        {"padding followed by data", "-----BEGIN DATA-----\nQQ==AAAA\n-----END DATA-----\n", 0},
        {"missing footer", "-----BEGIN DATA-----\nQQ==\n", 0},
        {"empty body", "-----BEGIN DATA-----\n-----END DATA-----\n", 0},
        {"embedded base64 spaces", "-----BEGIN DATA-----\nA A E =\n-----END DATA-----\n", 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        compare_pem(cases[i].name, cases[i].text, (int)strlen(cases[i].text), cases[i].blocks);

    BIO *generated = BIO_new(BIO_s_mem());
    assert(generated);
    unsigned char payload[512];
    for (size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (unsigned char)(i * 71);
    for (int i = 1; i <= 512; i++)
        assert(PEM_write_bio(generated, "TEST", "", payload, i) > 0);
    char *text = NULL;
    long length = BIO_get_mem_data(generated, &text);
    compare_pem("OpenSSL-generated data", text, (int)length, 512);
    BIO_free(generated);
    printf("BIO and PEM differential tests passed against %s\n", OpenSSL_version(OPENSSL_VERSION));
}
