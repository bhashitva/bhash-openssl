"""Exercise the ML-KEM genpkey and pkey commands against OpenSSL 3.5."""

import subprocess
import sys
from pathlib import Path

bhash, openssl = sys.argv[1:]


def run(tool, *args, data=b"", reject=False):
    result = subprocess.run([tool, *args], input=data, capture_output=True, timeout=20)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Invalid key or option accepted by {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} {args} failed with status {result.returncode}")
    return result.stdout


def convert(tool, data, source, target, *options):
    return run(tool, "pkey", "-inform", source, "-outform", target, *options, data=data)


def exchange(name, producer, consumer, fmt):
    other = "DER" if fmt == "PEM" else "PEM"
    key = run(producer, "genpkey", "-algorithm", name, "-outform", fmt)
    if fmt == "PEM" and not key.startswith(b"-----BEGIN PRIVATE KEY-----"):
        raise RuntimeError(f"{name} missing PKCS#8 label")
    run(consumer, "pkey", "-inform", fmt, "-check", "-noout", data=key)
    converted = convert(consumer, key, fmt, other)
    run(producer, "pkey", "-inform", other, "-check", "-noout", data=converted)
    reference = convert(openssl, key, fmt, "DER", "-pubout")
    public = convert(consumer, converted, other, fmt, "-pubout")
    if fmt == "PEM" and not public.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise RuntimeError(f"{name} missing public key label")
    for tool in (bhash, openssl):
        if convert(tool, public, fmt, "DER", "-pubin") != reference:
            raise RuntimeError(f"{name} public key changed during {fmt} conversion")
        run(tool, "pkey", "-inform", fmt, "-pubin", "-pubcheck", "-noout", data=public)
    view = run(bhash, "pkey", "-inform", fmt, "-text_pub", "-noout", data=key)
    if name.encode() + b" Public-Key:" not in view or b"ek:" not in view or b"dk:" in view or b"seed:" in view:
        raise RuntimeError(f"{name} incorrect public view")


def der(tag, data):
    length = len(data)
    size = bytes([length]) if length < 128 else b"\x82" + length.to_bytes(2, "big")
    return bytes([tag]) + size + data


def check_formats(name, oid, private_size, public_size):
    # Use the OpenSSL-generated key to exercise the three standardized PKCS#8 forms.
    key = run(openssl, "genpkey", "-algorithm", name, "-outform", "DER")
    alg = bytes.fromhex("300b06096086480165030404") + bytes([oid])
    prefix = b"\x02\x01\x00" + alg
    seed, expanded = key[-private_size - 68:-private_size - 4], key[-private_size:]
    combined = der(48, der(4, seed) + der(4, expanded))
    if key != der(48, prefix + der(4, combined)):
        raise RuntimeError(f"{name} unexpected OpenSSL PKCS#8 layout")
    reference = convert(openssl, key, "DER", "DER", "-pubout")
    for form in (der(0x80, seed), der(4, expanded), combined):
        private = der(48, prefix + der(4, form))
        result = convert(bhash, private, "DER", "DER", "-check")
        if convert(openssl, result, "DER", "DER", "-pubout") != reference:
            raise RuntimeError(f"{name} incorrect PKCS#8 import")
        if form[0] == 4 and result != private:
            raise RuntimeError(f"{name} expanded-only key changed")
    # Reject inconsistent pairs and invalid encodings without creating output.
    invalid = [
        key[:-1], key + b"\x00", key[:-1] + bytes([key[-1] ^ 1]),
        der(48, prefix + der(4, der(0x80, seed[:-1]))),
        der(48, prefix + der(4, der(4, expanded[:-1]))),
        der(48, prefix + der(4, der(4, expanded[:-33] + bytes([expanded[-33] ^ 1]) + expanded[-32:]))),
        der(48, prefix + der(4, der(48, der(4, seed) + der(4, expanded) + b"\x00"))),
    ]
    for bad in invalid:
        run(bhash, "pkey", "-inform", "DER", "-out", "rejected-mlkem.pem", data=bad, reject=True)
    if Path("rejected-mlkem.pem").exists():
        raise RuntimeError(f"{name} published a rejected private key")
    public = reference[-public_size:]
    for bad in (der(48, alg + der(3, b"\x01" + public)),
                der(48, alg + der(3, b"\x00" + public[:-1])),
                der(48, alg + der(3, b"\x00\xff\xff" + public[2:])),
                der(48, der(48, alg[2:] + b"\x05\x00") + der(3, b"\x00" + public))):
        run(bhash, "pkey", "-inform", "DER", "-pubin", "-pubcheck", data=bad, reject=True)
    run(bhash, "pkey", "-inform", "DER", "-traditional", data=key, reject=True)
    run(bhash, "pkey", "-inform", "DER", "-pubin", data=key, reject=True)
    run(bhash, "pkey", "-inform", "DER", data=reference, reject=True)
    run(bhash, "genpkey", "-algorithm", name, "-pkeyopt", "rsa_keygen_bits:2048", reject=True)


for oid, (name, private_size, public_size) in enumerate((
    ("ML-KEM-512", 1632, 800),
    ("ML-KEM-768", 2400, 1184),
    ("ML-KEM-1024", 3168, 1568),
), 1):
    for fmt in ("PEM", "DER"):
        exchange(name, bhash, openssl, fmt)
        exchange(name, openssl, bhash, fmt)
    check_formats(name, oid, private_size, public_size)
    print(f"{name} CLI PEM and DER interoperability passed in both directions", flush=True)
