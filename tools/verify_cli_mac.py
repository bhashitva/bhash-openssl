"""Check HMAC streaming, key encodings and output formats against OpenSSL."""

import subprocess
import sys
from pathlib import Path

bhash, openssl = sys.argv[1:]
large = Path("digest-large").read_bytes()


def mac(tool, *args, data=b"", reject=False):
    result = subprocess.run([tool, "mac", *args], input=data, capture_output=True, timeout=30)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Accepted invalid MAC arguments {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {args}: {result.stderr!r}")
    return result.stdout


def compare(args, data=b""):
    expected = mac(openssl, *args, data=data)
    actual = mac(bhash, *args, data=data)
    if "-binary" not in args:
        expected = expected.replace(b"\r\n", b"\n")
    if actual != expected:
        raise RuntimeError(f"MAC mismatch for {args} on {len(data)} input bytes")
    return actual


def check_digest(digest, size, block):
    args = ["-digest", digest, "-macopt", "hexkey:008aFF01"]
    for length in (0, 1, block - 1, block, block + 1, 32767, 32768, 32769, len(large)):
        data = large[:length]
        raw = compare([*args, "-binary", "HMAC"], data)
        if len(raw) != size:
            raise RuntimeError(f"Incorrect {digest} tag length")
        if length in (0, 32768, len(large)):
            text = compare([*args, "-in", "-", "HMAC"], data)
            if text != raw.hex().upper().encode() + b"\n":
                raise RuntimeError(f"Incorrect {digest} stdout formatting")

    for length in (block - 1, block, block + 1, 257):
        key = "K" * length
        compare(["-macopt", "key:" + key, "-macopt", "digest:" + digest,
                 "-in", "digest-large", "-binary", "hmac"])
    compare(["-digest", digest, "-macopt", "key:two words:and a colon", "HMAC"], b"abc\x00def")

    for binary in (False, True):
        options = [*args, "-in", "digest-large"]
        if binary:
            options.append("-binary")
        native = Path(f"mac-{digest}-{binary}.native")
        reference = Path(f"mac-{digest}-{binary}.reference")
        for tool, path in ((bhash, native), (openssl, reference)):
            if mac(tool, *options, "-out", str(path), "HMAC"):
                raise RuntimeError("Unexpected MAC stdout with -out")
        if native.read_bytes() != reference.read_bytes():
            raise RuntimeError(f"Incorrect {digest} output file")
        if len(native.read_bytes()) != size * (1 if binary else 2):
            raise RuntimeError(f"Incorrect {digest} output file length")
        original = native.read_bytes()
        mac(bhash, *options, "-out", str(native), "HMAC", reject=True)
        if native.read_bytes() != original:
            raise RuntimeError("Overwrote an existing output file")


def check_invalid():
    digest = ["-digest", "SHA256"]
    key = ["-macopt", "key:test"]
    valid = [*digest, *key]
    for args in ([], digest, key, [*valid, "-digest", "SHA512"], [*valid, "-macopt", "digest:SHA256"],
                 [*valid, "-macopt", "hexkey:FF"], [*valid, "-in", "missing-input"], [*valid, "-in", "digest-large", "-in", "-"],
                 [*valid, "-binary", "-binary"], [*valid, "-unknown"], [*valid, "-macopt", "iv:123"],
                 ["-digest", "MD5", *key], ["-digest", "SHA-512x", *key], ["-digest", "SHA2-256x", *key],
                 *([*digest, "-macopt", "hexkey:" + value] for value in ("", "0", "0g", "a:b", "aa::bb", "ab:", "00:8a:FF:01"))):
        mac(bhash, *args, "-out", "mac-rejected", "HMAC", reject=True)
    mac(openssl, *digest, "-macopt", "hexkey:00:8a:FF:01", "HMAC", reject=True)
    for args in (valid, [*valid, "CMAC"], [*valid, "HMAC", "extra"], ["-digest", "HMAC"], ["-macopt", "HMAC"]):
        mac(bhash, *args, reject=True)
    if Path("mac-rejected").exists():
        raise RuntimeError("Created an output file for invalid input")


if b"-macopt" not in mac(bhash, "-help"):
    raise RuntimeError("Missing mac command help")
for name, length, width in (("SHA1", 20, 64), ("SHA256", 32, 64), ("SHA384", 48, 128), ("SHA512", 64, 128)):
    check_digest(name, length, width)
for name in ("sha256", "SHA-384", "sha2-512"):
    compare(["-digest", name, "-macopt", "hexkey:000102FF", "-in", "digest-empty", "HMAC"])
check_invalid()
print("HMAC CLI streaming, text and binary interoperability passed with OpenSSL", flush=True)
