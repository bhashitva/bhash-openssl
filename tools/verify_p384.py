"""Cross-check mixed-curve certificate chains with the reference OpenSSL CLI."""
import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args, valid=True):
    result = subprocess.run(args, capture_output=True, timeout=30, env={**os.environ, "OPENSSL_CONF": os.devnull})
    if (result.returncode == 0) != valid:
        raise AssertionError(f"{args}: exit {result.returncode}, {result.stdout!r}, {result.stderr!r}")


def pem(data):
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(data) + b"-----END CERTIFICATE-----\n"


def verify(pki, reference, folder):
    root, issuer, leaf = (folder / f"{name}.pem" for name in ("root", "issuer", "server"))
    ca_ext = folder / "ca.ext"
    ca_ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                      "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                      "authorityKeyIdentifier=keyid\n")
    leaf_ext = folder / "server.ext"
    leaf_ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:server.example.test\n")
    for name, curve in [("root", "secp384r1"), ("issuer", "secp384r1"), ("server", "prime256v1")]:
        key = folder / (name + ".key")
        run(reference, "ecparam", "-name", curve, "-genkey", "-noout", "-out", key)
        run(reference, "req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", folder / (name + ".csr"))

    run(reference, "req", "-new", "-x509", "-key", folder / "root.key", "-subj", "/CN=root",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-sha384", "-days", "30", "-out", root)
    run(reference, "x509", "-req", "-in", folder / "issuer.csr", "-CA", root, "-CAkey", folder / "root.key",
        "-set_serial", "2", "-days", "20", "-sha384", "-extfile", ca_ext, "-out", issuer)
    args = [reference, "x509", "-req", "-in", folder / "server.csr", "-CA", issuer,
            "-CAkey", folder / "issuer.key", "-set_serial", "3", "-days", "10", "-extfile", leaf_ext]
    run(*args, "-sha384", "-out", leaf)
    verify_args = ["verify", "-CAfile", root, "-untrusted", issuer, "-verify_hostname", "server.example.test"]
    for cli in (reference, pki):
        run(cli, *verify_args, leaf)

    # A valid ECDSA signature with the wrong digest for this curve is outside the profile.
    wrong = folder / "wrong-digest.pem"
    run(*args, "-sha256", "-out", wrong)
    run(pki, *verify_args, wrong, valid=False)
    # Keep both algorithm identifiers and the chain intact but damage the signature.
    der = base64.b64decode(b"".join(leaf.read_bytes().splitlines()[1:-1]))
    damaged = folder / "damaged.pem"
    damaged.write_bytes(pem(der[:-1] + bytes([der[-1] ^ 1])))
    for cli in (reference, pki):
        run(cli, *verify_args, damaged, valid=False)
    # Reject the same leaf if the outer signature identifier differs from the inner one.
    oid = bytes.fromhex("06082a8648ce3d040303")
    offset = der.rindex(oid) + len(oid) - 1
    mismatched = folder / "mismatch.pem"
    mismatched.write_bytes(pem(der[:offset] + b"\x02" + der[offset + 1:]))
    run(pki, *verify_args, mismatched, valid=False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        verify(sys.argv[1], sys.argv[2], Path(directory))
    print("P-384/SHA-384 certificate verification passed")
