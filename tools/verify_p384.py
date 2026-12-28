"""Cross-check mixed-curve certificate chains with the reference OpenSSL CLI."""
import base64
import hashlib
import socket
import time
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


def make_identities(reference, folder):
    # Keep the original P-256 leaf as a separate control for issuer/leaf selection.
    issuer = folder / "issuer.pem"
    for side in ("server", "client"):
        name = "p384-" + side
        key = folder / (name + ".key")
        if side == "server":
            run(reference, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key)
        else:
            run(reference, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", key)
        csr = folder / (name + ".csr")
        run(reference, "req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr)
        ext = folder / (name + ".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       f"extendedKeyUsage={side}Auth\nsubjectAltName=DNS:{side}.example.test\n")
        leaf = folder / (name + ".pem")
        run(reference, "x509", "-req", "-in", csr, "-CA", issuer, "-CAkey", folder / "issuer.key",
            "-set_serial", "4" if side == "server" else "5", "-days", "10", "-sha384", "-extfile", ext, "-out", leaf)
        run(reference, "verify", "-CAfile", folder / "root.pem", "-untrusted", issuer, leaf)
    for name in ("p384-client", "p384-server", "mixed"):
        leaf = folder / ("server.pem" if name == "mixed" else name + ".pem")
        data = leaf.read_bytes()
        (folder / (name + "-chain.pem")).write_bytes(data + issuer.read_bytes())
        der = base64.b64decode(b"".join(data.splitlines()[1:-1]))
        (folder / (name + ".sha256")).write_bytes(hashlib.sha256(der).digest())


def handshake(compat, reference, folder, version, profile):
    sigalgs = "ecdsa_secp384r1_sha384"
    if profile == "mixed":
        sigalgs += ":ecdsa_secp256r1_sha256"
    options = ["-tls1_" + version[-1], "-groups", "X25519:P-256:P-384", "-alpn", "http/1.1",
               "-sigalgs", sigalgs, "-client_sigalgs", "ecdsa_secp384r1_sha384",
               "-CAfile", "root.pem", "-verify_return_error", "-cert_chain", "issuer.pem"]
    if version == "12":
        options += ["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"]
    else:
        options += ["-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    server = "server" if profile == "mixed" else "p384-server"
    env = {**os.environ, "OPENSSL_CONF": os.devnull}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    args = [reference, "s_server", "-accept", "127.0.0.1:" + port, "-www", "-naccept", "1",
            "-cert", server + ".pem", "-key", server + ".key", "-Verify", "2",
            *options]
    with subprocess.Popen(args, cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as peer:
        try:
            time.sleep(0.3)
            result = subprocess.run([compat, port, profile, version], cwd=folder, capture_output=True, timeout=20)
            if result.returncode:
                raise AssertionError((args, result.stdout, result.stderr))
            print(result.stdout.decode().strip())
            log = peer.communicate(timeout=10)[0]
            if peer.returncode:
                raise AssertionError((args, log))
        finally:
            if peer.poll() is None:
                peer.kill()
                print(peer.communicate()[0].decode(errors="replace"))

    with subprocess.Popen([compat, "0", profile, version], cwd=folder, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as peer:
        try:
            port = peer.stdout.readline().strip().decode()
            if not port.isdigit():
                raise AssertionError(port)
            args = [reference, "s_client", "-connect", "127.0.0.1:" + port, "-quiet", "-ign_eof",
                    "-cert", "p384-client.pem", "-key", "p384-client.key", "-servername", "server.example.test",
                    "-verify_hostname", "server.example.test", *options]
            result = subprocess.run(args, cwd=folder, env=env, input=b"GET / HTTP/1.0\r\n\r\n",
                                    capture_output=True, timeout=20)
            log = peer.communicate(timeout=10)[0]
            if result.returncode or peer.returncode or b"OpenSSL compatibility" not in result.stdout:
                raise AssertionError((args, log, result.stdout, result.stderr))
            print(log.decode().strip())
        finally:
            if peer.poll() is None:
                peer.kill()
                print(peer.communicate()[0].decode(errors="replace"))


if __name__ == "__main__":
    pki, reference = (Path(path).resolve() for path in sys.argv[1:3])
    compat = pki.with_name("compat" + pki.suffix)
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        verify(pki, reference, folder)
        print("P-384/SHA-384 certificate verification passed")
        make_identities(reference, folder)
        subprocess.run([compat, "0", "p384-check"], cwd=folder, check=True, timeout=20)
        for version in ("12", "13"):
            for profile in ("p384", "mixed"):
                handshake(compat, reference, folder, version, profile)
