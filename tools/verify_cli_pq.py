"""Check post-quantum key files and pkeyutl operations with OpenSSL 3.5."""

import os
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
    path = Path(f"{name}-{Path(producer).stem}.{fmt.lower()}")
    run(producer, "genpkey", "-algorithm", name, "-outform", fmt, "-out", str(path))
    key = path.read_bytes()
    if fmt == "PEM" and not key.startswith(b"-----BEGIN PRIVATE KEY-----"):
        raise RuntimeError(f"{name} missing PKCS#8 label")
    run(consumer, "pkey", "-inform", fmt, "-check", "-noout", "-in", str(path))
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
    public_label = b"ek:" if name.startswith("ML-KEM") else b"pub:"
    if (name.encode() + b" Public-Key:" not in view or public_label not in view
            or any(label in view for label in (b"dk:", b"priv:", b"seed:"))):
        raise RuntimeError(f"{name} incorrect public view")
    return key, reference


def der(tag, data):
    length = len(data)
    if length < 128:
        size = bytes([length])
    elif length < 256:
        size = b"\x81" + bytes([length])
    else:
        size = b"\x82" + length.to_bytes(2, "big")
    return bytes([tag]) + size + data


def check_formats(name, oid, private_size, public_size, key, reference):
    # SLH-DSA has a raw PKCS#8 payload. ML-KEM and ML-DSA use three tagged forms.
    is_kem = name.startswith("ML-KEM")
    is_slh = name.startswith("SLH-DSA")
    alg = bytes.fromhex("300b060960864801650304") + bytes([4 if is_kem else 3, oid])
    prefix = b"\x02\x01\x00" + alg
    expanded = key[-private_size:]
    invalid = [key[:-1], key + b"\x00", key[:-1] + bytes([key[-1] ^ 1])]
    if is_slh:
        expected_public = der(48, alg + der(3, b"\x00" + expanded[-public_size:]))
        if key != der(48, prefix + der(4, expanded)) or reference != expected_public:
            raise RuntimeError(f"{name} incorrect PKCS#8 or SubjectPublicKeyInfo layout")
        invalid.extend([
            der(48, prefix + der(4, expanded[:-1])),
            der(48, prefix + der(4, expanded + b"\x00")),
            der(48, prefix + der(4, der(4, expanded))),
            der(48, b"\x02\x01\x00" + der(48, alg[2:] + b"\x05\x00") + der(4, expanded)),
        ])
    else:
        seed_size = 64 if is_kem else 32
        seed = key[-private_size - 4 - seed_size:-private_size - 4]
        combined = der(48, der(4, seed) + der(4, expanded))
        if key != der(48, prefix + der(4, combined)):
            raise RuntimeError(f"{name} unexpected OpenSSL PKCS#8 layout")
        for form in (der(0x80, seed), der(4, expanded), combined):
            private = der(48, prefix + der(4, form))
            result = convert(bhash, private, "DER", "DER", "-check")
            if convert(openssl, result, "DER", "DER", "-pubout") != reference:
                raise RuntimeError(f"{name} incorrect PKCS#8 import")
            expected = private if form[0] == 4 else key
            if result != expected:
                raise RuntimeError(f"{name} unexpected private key conversion")
        invalid.extend([
            der(48, prefix + der(4, der(0x80, seed[:-1]))),
            der(48, prefix + der(4, der(4, expanded[:-1]))),
            der(48, prefix + der(4, der(4, expanded[:-33] + bytes([expanded[-33] ^ 1]) + expanded[-32:]))),
            der(48, prefix + der(4, der(48, der(4, bytes([seed[0] ^ 1]) + seed[1:]) + der(4, expanded)))),
            der(48, prefix + der(4, der(48, der(4, seed) + der(4, expanded) + b"\x00"))),
        ])
    for bad in invalid:
        run(bhash, "pkey", "-inform", "DER", "-out", "rejected-pq.pem", data=bad, reject=True)
    if Path("rejected-pq.pem").exists():
        raise RuntimeError(f"{name} published a rejected private key")
    public = reference[-public_size:]
    invalid_public = [
        der(48, alg + der(3, b"\x01" + public)),
        der(48, alg + der(3, b"\x00" + public[:-1])),
        der(48, der(48, alg[2:] + b"\x05\x00") + der(3, b"\x00" + public)),
    ]
    if is_kem:
        invalid_public.append(der(48, alg + der(3, b"\x00\xff\xff" + public[2:])))
    elif not is_slh:
        # ML-DSA stores the hash of its public key at offset 64.
        corrupt = expanded[:64] + bytes([expanded[64] ^ 1]) + expanded[65:]
        run(bhash, "pkey", "-inform", "DER", "-check", "-noout",
            data=der(48, prefix + der(4, der(4, corrupt))), reject=True)
    if not is_kem:
        view = run(bhash, "pkey", "-inform", "DER", "-text", "-noout", data=key)
        if not view.startswith(name.encode() + b" Private-Key:\n"):
            raise RuntimeError(f"{name} incorrect private view")
        fields = view.splitlines()[1:]
        expected_fields = [(b"priv:", expanded), (b"pub:", public)]
        if not is_slh:
            expected_fields.insert(0, (b"seed:", seed))
        for label, material in expected_fields:
            count = (len(material) + 15) // 16
            if fields[0] != label or b":".join(fields[1:count + 1]) != material.hex(":").encode():
                raise RuntimeError(f"{name} incorrect {label!r} field")
            fields = fields[count + 1:]
    for bad in invalid_public:
        run(bhash, "pkey", "-inform", "DER", "-pubin", "-pubcheck", data=bad, reject=True)
    run(bhash, "pkey", "-inform", "DER", "-traditional", data=key, reject=True)
    run(bhash, "pkey", "-inform", "DER", "-pubin", data=key, reject=True)
    run(bhash, "pkey", "-inform", "DER", data=reference, reject=True)
    run(bhash, "genpkey", "-algorithm", name, "-pkeyopt", "rsa_keygen_bits:2048", reject=True)


def check_secret(path, expected):
    if len(expected) != 32 or path.read_bytes() != expected:
        raise RuntimeError(f"{path} incorrect ML-KEM shared secret")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise RuntimeError(f"{path} has group or other permissions")


def check_pkeyutl(name, size, fmt, key, sender, receiver):
    # PEM tests use the documented file workflow. DER tests use binary pipes.
    stem = f"{name}-{fmt}-{Path(sender).stem}"
    private = Path(f"{name}-{Path(openssl).stem}.{fmt.lower()}")
    public = Path(stem + ".pub")
    sealed = Path(stem + ".ct")
    sent = Path(stem + ".sent")
    received = Path(stem + ".received")
    public_key = convert(receiver, key, fmt, fmt, "-pubout")
    public.write_bytes(public_key)
    encap = ["pkeyutl", "-encap", "-inkey", str(public), "-secret", str(sent)]
    decap = ["pkeyutl", "-decap", "-inkey", str(private)]
    if fmt == "PEM":
        run(sender, *encap, "-pubin", "-out", str(sealed))
        ciphertext = sealed.read_bytes()
        run(receiver, *decap, "-in", str(sealed), "-secret", str(received))
        if receiver == bhash:
            check_secret(received, sent.read_bytes())
        elif received.read_bytes() != sent.read_bytes():
            raise RuntimeError(f"{name} file exchange failed")
    else:
        ciphertext = run(sender, *encap, "-keyform", "DER")
        if run(receiver, *decap, "-keyform", "DER", data=ciphertext) != sent.read_bytes():
            raise RuntimeError(f"{name} binary pipe exchange failed")
    if len(ciphertext) != size:
        raise RuntimeError(f"{name} incorrect ciphertext size")
    if len(sent.read_bytes()) != 32:
        raise RuntimeError(f"{name} incorrect secret length")
    if sender == bhash and os.name == "posix" and sent.stat().st_mode & 0o077:
        raise RuntimeError(f"{name} encapsulation secret has group or other permissions")

    if receiver == bhash:
        # A correctly sized modified ciphertext uses implicit rejection.
        # Both implementations must produce the same alternate secret.
        changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        alternate = run(openssl, *decap, data=changed)
        if len(alternate) != 32 or alternate == sent.read_bytes() or run(bhash, *decap, data=changed) != alternate:
            raise RuntimeError(f"{name} implicit rejection differs")
        alias = Path(stem + ".alias")
        run(bhash, *decap, "-out", str(alias), data=ciphertext)
        check_secret(alias, sent.read_bytes())
        for invalid in (b"", ciphertext[:-1], ciphertext + b"\x00"):
            run(bhash, *decap, "-secret", "rejected.secret", data=invalid, reject=True)
        if Path("rejected.secret").exists():
            raise RuntimeError(f"{name} wrote a secret for an invalid length")
    else:
        # A failed second output must preserve the first caller's files.
        original = sent.read_bytes()
        run(bhash, *encap, "-out", "rejected.ct", reject=True)
        if Path("rejected.ct").exists() or sent.read_bytes() != original:
            raise RuntimeError(f"{name} modified existing output")
        fresh = Path("rejected.secret")
        run(bhash, "pkeyutl", "-encap", "-inkey", str(public), "-secret", str(fresh),
            "-out", str(public), reject=True)
        if fresh.exists() or public.read_bytes() != public_key:
            raise RuntimeError(f"{name} failed to roll back ciphertext collision")
        run(bhash, "pkeyutl", "-encap", "-inkey", str(public), "-secret", str(fresh),
            "-out", str(fresh), reject=True)
        if fresh.exists():
            raise RuntimeError(f"{name} accepted a shared output path")


def check_signature(name, fmt, size, key, sender, receiver):
    stem = f"{name}-{fmt}-{Path(sender).stem}"
    private = f"{name}-{Path(sender).stem}.{fmt.lower()}"
    public = Path(stem + ".public")
    public.write_bytes(convert(receiver, key, fmt, fmt, "-pubout"))
    message = Path(stem + ".message")
    data = bytes(range(256)) * 257 + b"\x00\xff\r\n"
    message.write_bytes(data)
    signature = Path(stem + ".sig")
    sign = ["pkeyutl", "-sign", "-inkey", private]
    verify = ["pkeyutl", "-verify", "-pubin", "-inkey", str(public), "-sigfile", str(signature)]
    if fmt == "PEM":
        sign += ["-pkeyopt", "context-string:example"]
        verify += ["-pkeyopt", "hexcontext-string:6578616d706c65"]
    else:
        context = ["-pkeyopt", "hexcontext-string:" + bytes(range(255)).hex()]
        sign += ["-keyform", "DER", "-rawin", *context]
        verify += ["-keyform", "DER", *context]
    if sender == bhash and fmt == "DER":
        signature.write_bytes(run(sender, *sign, data=data))
    else:
        run(sender, *sign, "-in", str(message), "-out", str(signature))
    signed = signature.read_bytes()
    if len(signed) != size:
        raise RuntimeError(f"{name} incorrect signature length")
    if receiver == bhash and fmt == "DER":
        result = run(receiver, *verify, data=data)
    else:
        result = run(receiver, *verify, "-in", str(message))
    if result.strip() != b"Signature Verified Successfully":
        raise RuntimeError(f"{name} incorrect verification result")
    if receiver == bhash:
        # OpenSSL also accepts the private key for verification without -pubin.
        report = Path(stem + ".result")
        run(bhash, "pkeyutl", "-verify", "-inkey", private, "-sigfile", str(signature),
            "-in", str(message), "-out", str(report), *verify[-2:])
        if report.read_bytes().strip() != b"Signature Verified Successfully":
            raise RuntimeError(f"{name} private key verification failed")
        for options, changed in ((verify, data + b"\x00"), (verify[:-2], data)):
            invalid = subprocess.run([bhash, *options], input=changed, capture_output=True, timeout=20)
            if invalid.returncode != 1 or invalid.stdout.strip() != b"Signature Verification Failure":
                raise RuntimeError(f"{name} accepted an incorrect message or context")
        bad = Path(stem + ".bad")
        for altered in (bytes([signed[0] ^ 1]) + signed[1:], signed[:-1], signed + b"\x00"):
            bad.write_bytes(altered)
            invalid = subprocess.run([bhash, "pkeyutl", "-verify", "-pubin", "-inkey", str(public),
                                      "-sigfile", str(bad), *verify[-2:]],
                                     input=data, capture_output=True, timeout=20)
            if invalid.returncode != 1 or b"Successfully" in invalid.stdout:
                raise RuntimeError(f"{name} accepted an invalid signature")
    elif name.startswith("ML-DSA") or (fmt == "PEM" and name.endswith("128f")):
        # Bhash can sign and verify an empty message on stdin.
        empty = Path(stem + ".empty")
        empty.write_bytes(run(bhash, "pkeyutl", "-sign", "-inkey", private))
        if run(bhash, "pkeyutl", "-verify", "-pubin", "-inkey", str(public),
               "-sigfile", str(empty)).strip() != b"Signature Verified Successfully":
            raise RuntimeError(f"{name} empty message failed")


def check_slh_options():
    # SHA2 and SHAKE have identical signature lengths at the same profile.
    # Verification must use the algorithm from the key, even at equal lengths.
    stem = "SLH-DSA-SHA2-128f-PEM-openssl"
    other = "SLH-DSA-SHAKE-128f-PEM-openssl.public"
    result = subprocess.run([bhash, "pkeyutl", "-verify", "-pubin", "-inkey", other,
                             "-sigfile", stem + ".sig", "-in", stem + ".message",
                             "-pkeyopt", "context-string:example"],
                            capture_output=True, timeout=20)
    if result.returncode != 1 or result.stdout.strip() != b"Signature Verification Failure":
        raise RuntimeError("SLH-DSA accepted a signature from a different variant")
    run(bhash, "pkeyutl", "-sign", "-inkey", other, "-pubin", reject=True)
    run(bhash, "pkeyutl", "-sign", "-inkey", "SLH-DSA-SHA2-128f-bhash-openssl.pem",
        "-digest", "sha256", reject=True)
    run(bhash, "pkeyutl", "-encap", "-inkey", other, "-secret", "rejected.secret", reject=True)


def check_mldsa_options():
    private = "ML-DSA-44-bhash-openssl.pem"
    public = "ML-DSA-44-PEM-bhash-openssl.public"
    signature = "ML-DSA-44-PEM-bhash-openssl.sig"
    sign = ["pkeyutl", "-sign", "-inkey", private]
    for options in (
        ["-pubin"], ["-sigfile", signature], ["-verify"], ["-encap"], ["-decap"],
        ["-secret", "rejected.secret"], ["-digest", "sha256"], ["-rawin", "-rawin"],
        ["-pkeyopt", "context-string:" + "x" * 256],
        ["-pkeyopt", "hexcontext-string:" + "ff" * 256],
        ["-pkeyopt", "hexcontext-string:abc"], ["-pkeyopt", "hexcontext-string:zz"],
        ["-pkeyopt", "context-string:a", "-pkeyopt", "context-string:b"],
        ["-in", "missing.message"],
    ):
        run(bhash, *sign, *options, "-out", "rejected.sig", reject=True)
    run(bhash, "pkeyutl", "-sign", "-inkey", public, reject=True)
    run(bhash, "pkeyutl", "-sign", "-inkey", "ML-KEM-512-bhash-openssl.pem", reject=True)
    run(bhash, "pkeyutl", "-verify", "-pubin", "-inkey", public, reject=True)
    run(bhash, "pkeyutl", "-verify", "-pubin", "-inkey", public, "-sigfile", signature,
        "-pkeyopt", "context-string:example", data=Path("ML-DSA-44-PEM-bhash-openssl.message").read_bytes())
    run(bhash, "pkeyutl", "-verify", "-pubin", "-inkey", public, "-sigfile", "missing.sig", reject=True)
    original = Path(signature).read_bytes()
    run(bhash, *sign, "-out", signature, reject=True)
    if Path(signature).read_bytes() != original:
        raise RuntimeError("pkeyutl overwrote an existing signature")
    if Path("rejected.sig").exists() or Path("rejected.secret").exists():
        raise RuntimeError("Rejected signature command published output")


def check_pkeyutl_options():
    help_text = run(bhash, "pkeyutl", "-help")
    for flag in (b"-encap", b"-decap", b"-inkey", b"-secret", b"-keyform", b"-sign", b"-verify", b"-sigfile", b"SLH-DSA-SHA2-", b"SLH-DSA-SHAKE-"):
        if flag not in help_text:
            raise RuntimeError("Incomplete pkeyutl help")
    public = "ML-KEM-512-PEM-bhash-openssl.pub"
    private = f"ML-KEM-512-{Path(openssl).stem}.pem"
    ciphertext = Path("ML-KEM-512-PEM-bhash-openssl.ct").read_bytes()
    for options in (
        ("-encap", "-inkey", public),
        ("-encap", "-secret", "rejected.secret"),
        ("-encap", "-inkey", private, "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-in", private, "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-keyform", "DER", "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-keyform", "unknown", "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-inkey", public, "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-secret", "rejected.secret", "-decap"),
        ("-encap", "-inkey", public, "-secret", "rejected.secret", "-secret", "rejected.ct"),
        ("-encap", "-inkey", "ML-DSA-44-public.pem", "-secret", "rejected.secret"),
        ("-decap", "-inkey", private, "-pubin"),
        ("-decap", "-inkey", public, "-secret", "rejected.secret"),
        ("-decap", "-inkey", private, "-secret", "rejected.secret", "-out", "rejected.ct"),
        ("-decap", "-inkey", private, "-in", "missing.ct", "-secret", "rejected.secret"),
        ("-decap", "-inkey", private, "-in", "ML-KEM-768-PEM-bhash-openssl.ct", "-secret", "rejected.secret"),
        ("-inkey", public, "-secret", "rejected.secret"),
        ("-encap", "-inkey", "missing.key", "-secret", "rejected.secret"),
        ("-encap", "-inkey", public, "-secret"),
    ):
        run(bhash, "pkeyutl", *options, data=ciphertext, reject=True)
    if Path("rejected.secret").exists() or Path("rejected.ct").exists():
        raise RuntimeError("Rejected pkeyutl command published output")


help_text = run(bhash, "genpkey", "-help")
for name, oid, private_size, public_size, output_size in (
    ("ML-KEM-512", 1, 1632, 800, 768),
    ("ML-KEM-768", 2, 2400, 1184, 1088),
    ("ML-KEM-1024", 3, 3168, 1568, 1568),
    ("ML-DSA-44", 17, 2560, 1312, 2420),
    ("ML-DSA-65", 18, 4032, 1952, 3309),
    ("ML-DSA-87", 19, 4896, 2592, 4627),
    ("SLH-DSA-SHA2-128s", 20, 64, 32, 7856),
    ("SLH-DSA-SHA2-128f", 21, 64, 32, 17088),
    ("SLH-DSA-SHA2-192s", 22, 96, 48, 16224),
    ("SLH-DSA-SHA2-192f", 23, 96, 48, 35664),
    ("SLH-DSA-SHA2-256s", 24, 128, 64, 29792),
    ("SLH-DSA-SHA2-256f", 25, 128, 64, 49856),
    ("SLH-DSA-SHAKE-128s", 26, 64, 32, 7856),
    ("SLH-DSA-SHAKE-128f", 27, 64, 32, 17088),
    ("SLH-DSA-SHAKE-192s", 28, 96, 48, 16224),
    ("SLH-DSA-SHAKE-192f", 29, 96, 48, 35664),
    ("SLH-DSA-SHAKE-256s", 30, 128, 64, 29792),
    ("SLH-DSA-SHAKE-256f", 31, 128, 64, 49856),
):
    if name.encode() not in help_text:
        raise RuntimeError(f"{name} missing from genpkey help")
    for fmt in ("PEM", "DER"):
        native_key, _ = exchange(name, bhash, openssl, fmt)
        key, reference = exchange(name, openssl, bhash, fmt)
        if name.startswith("ML-KEM"):
            check_pkeyutl(name, output_size, fmt, key, bhash, openssl)
            check_pkeyutl(name, output_size, fmt, key, openssl, bhash)
        else:
            check_signature(name, fmt, output_size, native_key, bhash, openssl)
            check_signature(name, fmt, output_size, key, openssl, bhash)
        if name == "ML-DSA-44" and fmt == "PEM":
            Path("ML-DSA-44-public.pem").write_bytes(convert(openssl, key, fmt, fmt, "-pubout"))
        if fmt == "DER":
            check_formats(name, oid, private_size, public_size, key, reference)
    print(f"{name} CLI PEM and DER interoperability passed in both directions", flush=True)
    print(f"{name} pkeyutl interoperability passed in both directions", flush=True)

check_pkeyutl_options()
check_mldsa_options()
check_slh_options()

for invalid in ("SLH-DSA-SHA2-128", "SLH-DSA-SHAKE-256x", "SLH-DSA-SHA3-128f",
                "SLH-DSA-SHA2-512s", "SLH-DSA-SHAKE-192s-extra"):
    run(bhash, "genpkey", "-algorithm", invalid, reject=True)
