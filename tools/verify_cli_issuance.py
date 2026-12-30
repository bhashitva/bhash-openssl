"""Cross-check CSR proof of possession, mixed issuers and certificate chains."""

import base64
import subprocess
import sys
from pathlib import Path

bhash, openssl = sys.argv[1:]
keys = {"rsa": "ref-RSA.pem", "p256": "ref-EC.pem", "p384": "issue-p384.pem", "ed": "ref-ED25519.pem"}
signatures = {"rsa": "sha256WithRSAEncryption", "p256": "ecdsa-with-SHA256",
              "p384": "ecdsa-with-SHA384", "ed": "ED25519"}
leaf = "issue-leaf.ext"
intermediate = "issue-intermediate.ext"
dns = "mixed.example.test"


def run(tool, *args, data=None, reject=False):
    result = subprocess.run([tool, *args], input=data, capture_output=True, timeout=60)
    if reject:
        if result.returncode != 1:
            raise RuntimeError(f"Accepted invalid issuance arguments {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {args}: {result.stderr!r}")
    return result.stdout


def digest(name):
    return {"rsa": ["-sha256"], "p256": ["-sha256"], "p384": ["-sha384"], "ed": []}[name]


def check_identity(path, subject, signer, request=False):
    command = "req" if request else "x509"
    if request:
        run(openssl, command, "-in", path, "-verify", "-noout")
    public = run(openssl, command, "-in", path, "-pubkey", "-noout")
    expected = run(openssl, "pkey", "-in", keys[subject], "-pubout")
    if public != expected:
        raise RuntimeError(f"{path} has the wrong subject key")
    details = run(openssl, command, "-in", path, "-text", "-noout").decode("ascii")
    if "Signature Algorithm: " + signatures[signer] not in details:
        raise RuntimeError(f"{path} has the wrong signature algorithm")


def verify(path, root, middle=None, identity=True):
    args = ["verify", "-CAfile", root]
    if middle:
        args.extend(["-untrusted", middle])
    if identity:
        args.extend(["-verify_hostname", dns, "-verify_ip", "127.0.0.1"])
    run(openssl, *args, "-x509_strict", "-check_ss_sig", path)
    run(bhash, *args, path)


def prepare():
    run(openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", keys["p384"])
    Path(leaf).write_text(f"subjectAltName=DNS:{dns},IP:127.0.0.1\n", encoding="ascii")
    Path(intermediate).write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n", encoding="ascii")
    for name, key in keys.items():
        for tool, prefix in ((bhash, "native"), (openssl, "peer")):
            csr = f"issue-{prefix}-{name}.csr"
            root = f"issue-{prefix}-{name}.pem"
            run(tool, "req", "-new", "-key", key, *digest(name), "-subj", "/CN=" + dns, "-out", csr)
            check_identity(csr, name, name, request=True)
            extra = []
            if tool == openssl:
                extra = ["-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash"]
            run(tool, "req", "-new", "-x509", "-key", key, *digest(name), "-subj", f"/CN=Root-{name}",
                "-days", "3", *extra, "-out", root)
            check_identity(root, name, name)
            verify(root, root, identity=False)


def issue(issuer, subject, root, csr, path, extensions=leaf):
    run(bhash, "x509", "-req", "-in", csr, "-CA", root, "-CAkey", keys[issuer],
        *digest(issuer), "-days", "1", "-extfile", extensions, "-out", path)
    check_identity(path, subject, issuer)


def check_matrix():
    for issuer in keys:
        for subject in keys:
            for prefix in ("native", "peer"):
                root = f"issue-{prefix}-{issuer}.pem"
                csr = f"issue-{prefix}-{subject}.csr"
                path = f"issue-{issuer}-{subject}-{prefix}.crt"
                issue(issuer, subject, root, csr, path)
                verify(path, root)
            direct = f"issue-{issuer}-{subject}-direct.crt"
            root = f"issue-peer-{issuer}.pem"
            run(bhash, "req", "-new", "-x509", "-key", keys[subject], "-subj", "/CN=" + dns,
                "-CA", root, "-CAkey", keys[issuer], *digest(issuer), "-extfile", leaf, "-out", direct)
            check_identity(direct, subject, issuer)
            verify(direct, root)
        print(f"Mixed-key issuance with {issuer} CA passed for all four subject keys", flush=True)


def check_chain():
    root = "issue-native-ed.pem"
    middle = "issue-middle.pem"
    issue("ed", "p384", root, "issue-peer-p384.csr", middle, intermediate)
    verify(middle, root, identity=False)
    issued = "issue-middle-leaf.pem"
    issue("p384", "rsa", middle, "issue-native-rsa.csr", issued)
    verify(issued, root, middle)
    run(bhash, "verify", "-CAfile", root, issued, reject=True)
    for name in ("p256", "p384"):
        key = f"issue-sec1-{name}.pem"
        run(openssl, "pkey", "-in", keys[name], "-traditional", "-out", key)
        csr = f"issue-sec1-{name}.csr"
        run(bhash, "req", "-new", "-key", key, "-subj", "/CN=" + dns, "-out", csr)
        check_identity(csr, name, name, request=True)
        path = f"issue-sec1-{name}.crt"
        run(bhash, "x509", "-req", "-in", csr, "-CA", f"issue-native-{name}.pem",
            "-CAkey", key, "-extfile", leaf, "-out", path)
        verify(path, f"issue-native-{name}.pem")


def check_failures():
    target = "issue-rejected.pem"
    for name in keys:
        csr = f"issue-native-{name}.csr"
        der = bytearray(run(openssl, "req", "-in", csr, "-outform", "DER"))
        der[-1] ^= 1
        bad = f"issue-bad-{name}.csr"
        Path(bad).write_bytes(b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(der) +
                              b"-----END CERTIFICATE REQUEST-----\n")
        root = f"issue-native-{name}.pem"
        wrong = "ed" if name != "ed" else "p256"
        for request, ca, key in ((bad, root, keys[name]), (csr, root, keys[wrong]),
                                 (csr, f"issue-{name}-{name}-native.crt", keys[name])):
            run(bhash, "x509", "-req", "-in", request, "-CA", ca, "-CAkey", key, "-out", target, reject=True)
        run(bhash, "req", "-new", "-x509", "-key", keys[name], "-CA", root, "-CAkey", keys[wrong],
            "-out", target, reject=True)
    run(bhash, "x509", "-req", "-in", "issue-native-p256.csr", "-CA", "issue-middle.pem",
        "-CAkey", keys["p384"], "-extfile", intermediate, "-out", target, reject=True)
    run(bhash, "req", "-new", "-key", keys["p384"], "-sha256", "-out", target, reject=True)
    run(bhash, "req", "-new", "-key", keys["p256"], "-sha384", "-out", target, reject=True)
    if Path(target).exists():
        raise RuntimeError("Published invalid certificate or request")


prepare()
check_matrix()
check_chain()
check_failures()
print("Mixed-key req and x509 issuance interoperability passed with OpenSSL", flush=True)
