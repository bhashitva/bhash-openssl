"""Cross-check PKCS#8 conversion with the OpenSSL keys from the CLI suite."""

import os
import subprocess
import sys
from pathlib import Path

bhash, openssl = sys.argv[1:]
password = "file:pkcs8-pass.txt"
other = "file:pkcs8-other.txt"
encrypted_label = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
plain_label = b"-----BEGIN PRIVATE KEY-----"


def convert(tool, *args, data=None, reject=False):
    result = subprocess.run([tool, "pkcs8", *args], input=data, capture_output=True, timeout=60)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Accepted invalid PKCS#8 input {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {args}: {result.stderr!r}")
    return result.stdout


def compare(actual, expected, description):
    # Windows OpenSSL emits CRLF in text mode. DER must remain byte-exact.
    if actual.startswith(b"-----BEGIN ") and expected.startswith(b"-----BEGIN "):
        actual = actual.replace(b"\r\n", b"\n")
        expected = expected.replace(b"\r\n", b"\n")
    if actual != expected:
        raise RuntimeError(f"PKCS#8 conversion mismatch for {description}")


def check_plain(algorithm):
    pem = f"ref-{algorithm}.pem"
    der = f"ref-{algorithm}.der"
    for form, key in (("PEM", pem), ("DER", der)):
        for output in ("PEM", "DER"):
            args = ["-in", key, "-inform", form, "-outform", output, "-nocrypt"]
            for direction in ([], ["-topk8"]):
                opts = [*direction, *args]
                compare(convert(bhash, *opts), convert(openssl, *opts), (algorithm, opts))
    if algorithm in ("RSA", "EC"):
        legacy = convert(openssl, "-in", pem, "-nocrypt", "-traditional")
        compare(convert(bhash, "-in", pem, "-nocrypt", "-traditional"), legacy, algorithm)
        for form, data in (("PEM", legacy), ("DER", convert(openssl, "-in", pem, "-nocrypt", "-outform", "DER"))):
            compare(convert(bhash, "-topk8", "-nocrypt", "-inform", form, "-outform", "DER", data=data),
                    Path(der).read_bytes(), f"traditional {algorithm} {form}")
            convert(bhash, "-nocrypt", "-inform", form, data=data, reject=True)


def check_encryption(algorithm, cipher, form):
    plain = f"ref-{algorithm}.pem"
    expected = Path(f"ref-{algorithm}.der").read_bytes()
    encrypt = ["-topk8", "-in", plain, "-outform", form, "-passout", password]
    if cipher:
        encrypt += ["-v2", cipher, "-v2prf", "hmacWithSHA256", "-iter", "3072", "-saltlen", "24"]
    decrypt = ["-inform", form, "-passin", password]
    for writer, reader in ((bhash, openssl), (openssl, bhash)):
        data = convert(writer, *encrypt)
        if form == "PEM" and not data.startswith(encrypted_label):
            raise RuntimeError("Wrong encrypted PEM label")
        decoded = convert(reader, *decrypt, data=data)
        if not decoded.startswith(plain_label):
            raise RuntimeError("Wrong unencrypted PEM label")
        compare(convert(openssl, "-topk8", "-nocrypt", "-outform", "DER", data=decoded),
                expected, (algorithm, cipher, form))
        compare(convert(bhash, "-topk8", "-nocrypt", "-outform", "DER", *decrypt, data=data),
                expected, (algorithm, cipher, form, "encrypted input"))
        if algorithm == "RSA":
            compare(convert(bhash, *decrypt, "-outform", "DER", data=data),
                    convert(openssl, *decrypt, "-outform", "DER", data=data), "RSA DER")
    if algorithm == "ED25519" and not cipher:
        # Change the password and encoding without exposing plaintext on disk.
        rewrapped = convert(bhash, "-topk8", *decrypt, "-passout", other, "-outform", "DER", data=data)
        compare(convert(openssl, "-inform", "DER", "-passin", other, data=rewrapped),
                Path(plain).read_bytes(), "password change")


def check_failures():
    key = "ref-ED25519.pem"
    source = ["-in", key, "-topk8"]
    plain = ["-in", key, "-nocrypt"]
    output = ["-out", "pkcs8-rejected.pem"]
    for args in (source, [*source, "-nocrypt", "-passout", password], [*source, "-traditional", "-nocrypt"],
                 [*source, "-passout", password, "-v2", "des3"], [*source, "-passout", password, "-iter", "0"],
                 [*source, "-passout", password, "-iter", "1000001"], [*source, "-passout", password, "-saltlen", "65"],
                 [*source, "-passout", password, "-v2prf", "hmacWithSHA1"], [*source, "-passout", "file:missing.txt"],
                 [*plain, "-passin", password], [*plain, "-traditional"], [*plain, "-nocrypt"],
                 [*plain, "-outform", "BAD"], ["-in", key, "-passin", password]):
        convert(bhash, *args, *output, reject=True)
    encrypted = convert(openssl, *source, "-passout", password, "-outform", "DER")
    for invalid in (encrypted[:-1], encrypted + b"\x00", encrypted[:-1] + bytes([encrypted[-1] ^ 1])):
        convert(bhash, "-inform", "DER", "-passin", password, *output, data=invalid, reject=True)
    convert(bhash, "-inform", "DER", "-passin", other, *output, data=encrypted, reject=True)
    convert(bhash, "-inform", "DER", "-nocrypt", *output, data=encrypted, reject=True)
    pem = convert(bhash, *source, "-passout", password)
    convert(bhash, "-passin", password, *output, data=pem.replace(encrypted_label, plain_label), reject=True)
    convert(bhash, "-passin", password, *output, data=pem + pem, reject=True)
    if Path(output[1]).exists():
        raise RuntimeError("Published invalid key output")
    saved = Path("pkcs8-saved.pem")
    convert(bhash, *source, "-passout", password, "-out", str(saved))
    first = saved.read_bytes()
    Path("pkcs8-crlf.txt").write_bytes(b"test password for PKCS8\r\n")
    compare(convert(bhash, "-in", str(saved), "-passin", "file:pkcs8-crlf.txt"),
            Path(key).read_bytes(), "CRLF password")
    if os.name == "posix" and saved.stat().st_mode & 0o077:
        raise RuntimeError("Private file is accessible to other users")
    convert(bhash, *source, "-passout", password, "-out", str(saved), reject=True)
    compare(saved.read_bytes(), first, "existing file")
    if first == convert(bhash, *source, "-passout", password):
        raise RuntimeError("Repeated encryption produced identical ciphertext")


Path("pkcs8-pass.txt").write_bytes(b"test password for PKCS8\n")
Path("pkcs8-other.txt").write_bytes(b"another test password\n")
if b"-topk8" not in convert(bhash, "-help"):
    raise RuntimeError("Missing pkcs8 help")
for name in ("RSA", "EC", "ED25519"):
    check_plain(name)
    for encoding in ("PEM", "DER"):
        check_encryption(name, None, encoding)
for algorithm, cipher in (("EC", "aes-128-cbc"), ("ED25519", "aes-192-cbc"), ("RSA", "aes-256-cbc")):
    check_encryption(algorithm, cipher, "DER")
for algorithm in ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128f"):
    pem = f"ref-{algorithm}.pem"
    subprocess.run([openssl, "genpkey", "-algorithm", algorithm, "-out", pem], check=True, timeout=60)
    Path(f"ref-{algorithm}.der").write_bytes(convert(openssl, "-topk8", "-nocrypt", "-in", pem, "-outform", "DER"))
    check_encryption(algorithm, None, "PEM")
check_failures()
print("PKCS#8 CLI encrypted and unencrypted PEM and DER interoperability passed with OpenSSL", flush=True)
