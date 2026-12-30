"""Compare Bhash and OpenSSL key derivation, including CLI output framing."""

import os
import subprocess
import sys
from pathlib import Path

bhash, openssl = sys.argv[1:]
digests = (("SHA1", 20), ("SHA256", 32), ("SHA384", 48), ("SHA512", 64))


def derive(tool, *args, reject=False):
    result = subprocess.run([tool, "kdf", *args], capture_output=True, timeout=60)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Accepted invalid KDF options {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {args}: {result.stderr!r}")
    return result.stdout


def options(name, length, params):
    args = ["-keylen", str(length)]
    for param in params:
        args.extend(["-kdfopt", param])
    return [*args, name]


def compare(name, length, params, binary=True):
    args = options(name, length, params)
    if binary:
        args.insert(0, "-binary")
    actual = derive(bhash, *args)
    expected = derive(openssl, *args)
    if not binary:
        expected = expected.replace(b"\r\n", b"\n")
    if actual != expected or len(actual) != (length if binary else 3 * length + 1):
        raise RuntimeError(f"Different {name} result for {length} bytes, {params}")
    return actual


def check_hkdf():
    for digest, size in digests:
        base = [f"digest:{digest}", "hexkey:0001FF02", "hexsalt:00fe00"]
        info = ["info:prefix", "hexinfo:0001ff", "info:tail"]
        for length in (1, size, size + 1, 3 * size - 1, 255 * size):
            compare("HKDF", length, base + info)
        prk = compare("HKDF", size, base + ["mode:EXTRACT_ONLY"])
        expanded = compare("HKDF", size + 1, [f"digest:{digest}", "mode:EXPAND_ONLY",
                                               "hexkey:" + prk.hex(), *info])
        if expanded != compare("HKDF", size + 1, base + info + ["mode:EXTRACT_AND_EXPAND"]):
            raise RuntimeError(f"HKDF split modes disagree for {digest}")
        compare("hkdf", size + 3, [f"digest:{digest}", "key:secret", "mode:extract_and_expand"])
        compare("HKDF", size + 2, [f"digest:{digest}", "key:" + "k" * 150, "salt:" + "s" * 137,
                                   "info:" + "i" * 300])
    # RFC 5869 test case 1.
    output = compare("HKDF", 42, ["digest:SHA256", "hexkey:" + "0b" * 22,
                                   "hexsalt:000102030405060708090a0b0c",
                                   "hexinfo:f0f1f2f3f4f5f6f7f8f9"])
    if output.hex() != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865":
        raise RuntimeError("HKDF RFC 5869 test case 1 failed")


def check_pbkdf2():
    for digest, size in digests:
        for rounds in (1, 2, 4096):
            compare("PBKDF2", size + 7, [f"digest:{digest}", "hexpass:7000617373",
                                         "hexsalt:7300616c74", f"iter:{rounds}"])
        compare("pbkdf2", 2 * size + 1, [f"digest:{digest}", "pass:" + "p" * 160,
                                          "salt:" + "s" * 150, "iter:3"])
    compare("PBKDF2", 32, ["pass:password", "salt:salt"])
    compare("PBKDF2", 14, ["pass:test", "salt:1234567890123456", "iter:1000", "pkcs5:0"])
    compare("PBKDF2", 20, ["pass:", "salt:", "iter:2", "pkcs5:1"])


def check_format():
    for name, params in (("HKDF", ["key:secret", "salt:salty", "info:label"]),
                         ("PBKDF2", ["pass:password", "salt:salt", "iter:2"])):
        args = ["-digest", "SHA2-256", *options(name, 42, params)]
        text = derive(bhash, *args)
        ref = derive(openssl, *args).replace(b"\r\n", b"\n")
        raw = derive(bhash, "-binary", *args)
        if text != ref or text != raw.hex(":").upper().encode() + b"\n\n":
            raise RuntimeError(f"Incorrect {name} text format")
        for binary in (False, True):
            path = Path(f"kdf-{name}-{binary}.out")
            out = ["-out", str(path), *args]
            if binary:
                out.insert(0, "-binary")
            if derive(bhash, *out) or path.read_bytes() != (raw if binary else text):
                raise RuntimeError(f"Incorrect {name} output file")
            if os.name == "posix" and path.stat().st_mode & 0o077:
                raise RuntimeError("Derived key file accessible to other users")
            derive(bhash, *out, reject=True)
            if path.read_bytes() != (raw if binary else text):
                raise RuntimeError("Overwrote an existing key file")
        compare(name, 17, ["digest:SHA256", *params], binary=False)


def check_invalid():
    hk = ["digest:SHA256", "key:secret"]
    pb = ["pass:test", "salt:abc"]
    cases = [
        ("HKDF", 0, hk), ("HKDF", 8161, hk), ("HKDF", 31, hk + ["mode:EXTRACT_ONLY"]),
        ("HKDF", 32, ["key:secret"]), ("HKDF", 32, ["digest:SHA256"]),
        ("HKDF", 32, hk + ["key:another"]), ("HKDF", 32, hk + ["hexkey:abcd"]),
        ("HKDF", 32, hk + ["mode:unknown"]), ("HKDF", 32, hk + ["iter:2"]),
        ("HKDF", 32, hk + ["hexsalt:001"]), ("HKDF", 32, hk + ["hexinfo:zz"]),
        ("HKDF", 32, hk + ["salt:one", "salt:two"]), ("HKDF", 32, hk + ["pass:test"]),
        ("PBKDF2", 32, ["pass:test"]), ("PBKDF2", 32, ["salt:abc"]),
        ("PBKDF2", 32, pb + ["iter:0"]), ("PBKDF2", 32, pb + ["iter:1000001"]),
        ("PBKDF2", 32, pb + ["iter:1000000"]), ("PBKDF2", 32, pb + ["iter:2x"]),
        ("PBKDF2", 32, pb + ["pkcs5:0"]), ("PBKDF2", 32, pb + ["pkcs5:2"]),
        ("PBKDF2", 32, pb + ["info:label"]), ("PBKDF2", 32, pb + ["key:test"]),
        ("PBKDF2", 32, pb + ["digest:MD5"]), ("PBKDF2", 16385, pb),
        ("SCRYPT", 32, pb),
    ]
    # Windows limits the entire command line to 32,767 characters.
    if os.name == "posix":
        cases.append(("HKDF", 32, hk + ["info:" + "a" * 17000, "info:" + "b" * 17000]))
    for name, length, params in cases:
        derive(bhash, "-out", "kdf-rejected", *options(name, length, params), reject=True)
    for args in (["HKDF"], ["-keylen", "32", "HKDF"], ["-kdfopt", "HKDF"],
                 ["-digest", "SHA256", *options("HKDF", 32, hk)],
                 ["-binary", "-binary", *options("HKDF", 32, hk)],
                 ["-keylen", "32", *options("HKDF", 32, hk)]):
        derive(bhash, *args, reject=True)
    if Path("kdf-rejected").exists():
        raise RuntimeError("Created a file for invalid KDF parameters")


if b"-kdfopt" not in derive(bhash, "-help"):
    raise RuntimeError("Missing kdf help")
check_hkdf()
check_pbkdf2()
check_format()
check_invalid()
print("HKDF and PBKDF2 CLI interoperability passed with OpenSSL", flush=True)
