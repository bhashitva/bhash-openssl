"""Exchange RSA-3072, RSA-4096 and P-521 keys with OpenSSL on each CI platform."""

import subprocess
import sys


bhash, openssl = sys.argv[1:]


def run(tool, *args, data=b"", reject=False):
    result = subprocess.run([tool, *args], input=data, capture_output=True, timeout=300)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Invalid input accepted by {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} {args} failed with status {result.returncode}")
    return result.stdout


def convert(tool, key, source, target, *options):
    return run(tool, "pkey", "-inform", source, "-outform", target, *options, data=key)


def check_key(name, key, fmt):
    run(openssl, "pkey", "-inform", fmt, "-check", "-noout", data=key)
    run(bhash, "pkey", "-inform", fmt, "-check", "-noout", data=key)
    reference = run(openssl, "pkcs8", "-topk8", "-nocrypt", "-inform", fmt, "-outform", "DER", data=key)
    der = convert(bhash, key, fmt, "DER")
    if reference != der:
        raise RuntimeError(f"{name} PKCS#8 DER differs from OpenSSL")
    pem = convert(bhash, der, "DER", "PEM")
    if not pem.startswith(b"-----BEGIN PRIVATE KEY-----") or convert(bhash, pem, "PEM", "DER") != der:
        raise RuntimeError(f"{name} PKCS#8 round trip failed")
    public = convert(openssl, key, fmt, "DER", "-pubout")
    if convert(bhash, pem, "PEM", "DER", "-pubout") != public:
        raise RuntimeError(f"{name} public key differs from OpenSSL")
    public_pem = convert(bhash, public, "DER", "PEM", "-pubin", "-pubcheck")
    if convert(openssl, public_pem, "PEM", "DER", "-pubin") != public:
        raise RuntimeError(f"{name} public PEM conversion failed")
    legacy = convert(bhash, der, "DER", "PEM", "-traditional")
    label = b"EC" if name == "P-521" else b"RSA"
    if not legacy.startswith(b"-----BEGIN " + label + b" PRIVATE KEY-----"):
        raise RuntimeError(f"{name} incorrect traditional PEM label")
    run(openssl, "pkey", "-check", "-noout", data=legacy)
    if convert(bhash, legacy, "PEM", "DER") != der:
        raise RuntimeError(f"{name} traditional PEM round trip failed")
    raw = convert(openssl, legacy, "PEM", "DER", "-traditional")
    if convert(bhash, raw, "DER", "DER") != der or convert(bhash, pem, "PEM", "DER", "-traditional") != raw:
        raise RuntimeError(f"{name} traditional DER conversion failed")
    view = run(bhash, "pkey", "-text_pub", "-noout", data=pem)
    if b"public key" not in view or b"private" in view.lower():
        raise RuntimeError(f"{name} incorrect public view")
    private = run(bhash, "pkey", "-text", "-noout", data=pem)
    if b"private" not in private.lower() or not private.startswith(view):
        raise RuntimeError(f"{name} incorrect private view")
    # The last byte belongs to the RSA coefficient or the EC public point.
    damaged = der[:-1] + bytes([der[-1] ^ 1])
    run(bhash, "pkey", "-inform", "DER", "-check", data=damaged, reject=True)


def main():
    for name, algorithm, option, fmt in (
        ("RSA-3072", "RSA", "rsa_keygen_bits:3072", "PEM"),
        ("RSA-4096", "RSA", "rsa_keygen_bits:4096", "DER"),
        ("P-521", "EC", "ec_paramgen_curve:P-521", "PEM"),
    ):
        args = ("genpkey", "-algorithm", algorithm, "-pkeyopt", option)
        native = run(bhash, *args, "-outform", fmt)
        check_key(name, native, fmt)
        reference = run(openssl, *args)
        check_key(name, reference, "PEM")
        print(f"genpkey and pkey {name} passed OpenSSL private and public key interoperability", flush=True)
    run(bhash, "genpkey", "-algorithm", "EC", "-pkeyopt", "group:secp521r1", "-outform", "DER")
    run(bhash, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
        "-pkeyopt", "rsa_keygen_bits:4096", reject=True)
    run(bhash, "genpkey", "-algorithm", "EC", "-pkeyopt", "group:P-521",
        "-pkeyopt", "ec_paramgen_curve:P-256", reject=True)
    run(bhash, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:8192", reject=True)


if __name__ == "__main__":
    main()
