"""Cross-check CSR proof of possession, mixed issuers, certificate chains, CRLs, PKCS#12 bundles and CMS."""

import base64
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

bhash, openssl = sys.argv[1:]
keys = {"rsa": "ref-RSA.pem", "p256": "ref-EC.pem", "p384": "issue-p384.pem", "ed": "ref-ED25519.pem"}
signatures = {"rsa": "sha256WithRSAEncryption", "p256": "ecdsa-with-SHA256",
              "p384": "ecdsa-with-SHA384", "ed": "ED25519"}
leaf = "issue-leaf.ext"
intermediate = "issue-intermediate.ext"
dns = "mixed.example.test"


def run(tool, *args, data=None, reject=False, revoked=False):
    result = subprocess.run([tool, *args], input=data, capture_output=True, timeout=60)
    expected = 2 if revoked else 1 if reject else 0
    if result.returncode != expected or (revoked and tool == openssl and b"certificate revoked" not in result.stderr):
        raise RuntimeError(f"{tool} {args}: expected {expected}, got {result.returncode}: {result.stderr!r}")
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


def check_revocation(root, crl, cert, revoked=False, middle=None):
    args = ["verify", "-CAfile", root, "-CRLfile", crl, "-crl_check"]
    if middle:
        args[-1] = "-crl_check_all"
        args.extend(["-untrusted", middle])
    for tool in (bhash, openssl):
        run(tool, *args, cert, revoked=revoked)


def check_crl_signature(root, path, issuer):
    run(openssl, "crl", "-in", path, "-CAfile", root, "-verify", "-noout")
    details = run(openssl, "crl", "-in", path, "-text", "-noout").decode("ascii")
    if details.count("Signature Algorithm: " + signatures[issuer]) != 2:
        raise RuntimeError(f"{path} has the wrong CRL signature algorithm")
    number = run(openssl, "crl", "-in", path, "-noout", "-crlnumber")
    return int(number.split(b"=")[1], 0)


def openssl_crl(issuer, root, cert):
    config = f"issue-{issuer}.cnf"
    index = f"issue-{issuer}.index"
    md = {"ed": "default", "p384": "sha384"}.get(issuer, "sha256")
    Path(config).write_text(f"""[ca]
default_ca = issuer
[issuer]
database = {index}
certificate = {root}
private_key = {keys[issuer]}
default_md = {md}
default_crl_days = 1
""", encoding="ascii")
    serial = run(openssl, "x509", "-in", cert, "-noout", "-serial").decode("ascii").strip().split("=")[1]
    now = datetime.now(timezone.utc)
    expiry = (now + timedelta(days=1)).strftime("%y%m%d%H%M%SZ")
    revoked = now.strftime("%y%m%d%H%M%SZ")
    Path(index).write_text(f"R\t{expiry}\t{revoked}\t{serial}\tunknown\t/CN={dns}\n", encoding="ascii")
    path = f"issue-{issuer}-openssl.crl"
    run(openssl, "ca", "-config", config, "-gencrl", "-out", path)
    return path


def check_crls():
    for issuer, key in keys.items():
        root = f"issue-native-{issuer}.pem"
        db = f"issue-{issuer}-db"
        database = ["-CA", root, "-db", db]
        signer = ["-CAkey", key]
        run(bhash, "ca", "-init", *database)
        certs = []
        for subject in keys:
            cert = f"tracked-{issuer}-{subject}.pem"
            run(bhash, "x509", "-req", "-in", f"issue-peer-{subject}.csr", *database, *signer,
                "-extfile", leaf, "-days", "1", "-out", cert)
            verify(cert, root)
            certs.append(cert)

        clean = f"issue-{issuer}-clean.crl"
        current = f"issue-{issuer}-current.crl"
        run(bhash, "ca", "-gencrl", *database, *signer, "-out", clean)
        first = check_crl_signature(root, clean, issuer)
        check_revocation(root, clean, certs[0])
        for cert in certs[:3]:
            run(bhash, "ca", "-revoke", cert, *database)
        run(bhash, "ca", "-revoke", certs[0], *database)
        run(bhash, "ca", "-gencrl", *database, *signer, *digest(issuer), "-out", current)
        if check_crl_signature(root, current, issuer) <= first:
            raise RuntimeError(f"{issuer} CRL number failed to increase")
        for cert in certs:
            check_revocation(root, current, cert, revoked=cert != certs[-1])

        single = f"issue-{issuer}-single.crl"
        run(bhash, "crl", "-CA", root, *signer, "-revoke", certs[-1], *digest(issuer), "-out", single)
        check_crl_signature(root, single, issuer)
        check_revocation(root, single, certs[-1], revoked=True)
        check_revocation(root, single, certs[0])
        peer = openssl_crl(issuer, root, certs[1])
        check_revocation(root, peer, certs[1], revoked=True)
        check_revocation(root, peer, certs[0])
        bad = f"issue-{issuer}-bad.crl"
        run(openssl, "crl", "-in", current, "-badsig", "-out", bad)
        run(bhash, "verify", "-CAfile", root, "-CRLfile", bad, "-crl_check", certs[0], reject=True)

        wrong = "ed" if issuer != "ed" else "p256"
        invalid = "issue-rejected.crl"
        other = f"issue-{wrong}-rsa-native.crt"
        run(bhash, "ca", "-revoke", other, *database, reject=True)
        run(bhash, "ca", "-revoke", f"issue-{issuer}-rsa-native.crt", *database, reject=True)
        run(bhash, "crl", "-CA", root, *signer, "-revoke", other, "-out", invalid, reject=True)
        for command in (["ca", "-gencrl", *database], ["crl", "-CA", root]):
            run(bhash, *command, "-CAkey", keys[wrong], "-out", invalid, reject=True)
            if issuer != "ed":
                mismatch = "-sha256" if issuer == "p384" else "-sha384"
                run(bhash, *command, *signer, mismatch, "-out", invalid, reject=True)
        if Path(invalid).exists():
            raise RuntimeError("Published an invalid CRL")
        print(f"Mixed-key CA database and CRLs passed for {issuer}", flush=True)

    root, middle = "issue-native-ed.pem", "issue-middle.pem"
    cert = "issue-middle-leaf.pem"
    run(bhash, "crl", "-CA", middle, "-CAkey", keys["p384"], "-out", "middle.crl")
    run(bhash, "crl", "-CA", root, "-CAkey", keys["ed"], "-revoke", middle, "-out", "root-revoked.crl")
    for path, revoked in (("issue-ed-clean.crl", False), ("root-revoked.crl", True)):
        bundle = f"chain-{path}"
        Path(bundle).write_bytes(Path("middle.crl").read_bytes() + Path(path).read_bytes())
        check_revocation(root, bundle, cert, revoked=revoked, middle=middle)


def check_pfx_key(path, name):
    expected = run(openssl, "pkey", "-in", keys[name], "-pubout", "-outform", "DER")
    actual = run(openssl, "pkey", "-in", path, "-pubout", "-outform", "DER")
    if actual != expected:
        raise RuntimeError(f"{path} contains a different private key")
    run(openssl, "pkey", "-in", path, "-check", "-noout")


def check_pfx():
    password = "file:issue-pfx-password"
    Path("issue-pfx-password").write_bytes(b"mixed-pfx-test\n")
    Path("issue-pfx-wrong").write_bytes(b"wrong-password\n")
    invalid = "issue-pfx-rejected.pem"
    for name, issuer in (("p256", "ed"), ("p384", "p256"), ("ed", "p384")):
        root = f"issue-native-{issuer}.pem"
        cert = f"issue-{issuer}-{name}-native.crt"
        key = keys[name]
        if name != "ed":
            key = f"issue-sec1-{name}.pem"
        for producer, consumer, prefix in ((bhash, openssl, "native"), (openssl, bhash, "peer")):
            base = f"issue-pfx-{name}-{prefix}"
            for identity in (False, True):
                stem = base + ("-identity" if identity else "-key")
                archive = stem + ".p12"
                args = ["-export", "-inkey", key, "-passout", password, "-out", archive]
                if identity:
                    args.extend(["-in", cert, "-certfile", root])
                elif producer == openssl:
                    args.extend(["-nocerts", "-in", key])
                run(producer, "pkcs12", *args)
                if producer == bhash and sys.platform != "win32" and Path(archive).stat().st_mode & 0o077:
                    raise RuntimeError(f"Exposed permissions on {archive}")
                extract = ["pkcs12", "-in", archive, "-passin", password]
                recovered = stem + ".pem"
                run(consumer, *extract, "-nocerts", "-noenc", "-out", recovered)
                check_pfx_key(recovered, name)
                if consumer == bhash:
                    if not Path(recovered).read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----"):
                        raise RuntimeError(f"Expected PKCS#8 output for {name}")
                    if sys.platform != "win32" and Path(recovered).stat().st_mode & 0o077:
                        raise RuntimeError(f"Exposed permissions on {recovered}")
                    run(bhash, *extract, "-nocerts", "-out", invalid, reject=True)
                    run(bhash, "pkcs12", "-in", archive, "-passin", "file:issue-pfx-wrong",
                        "-noenc", "-out", invalid, reject=True)
                if identity:
                    combined = stem + "-combined.pem"
                    run(consumer, *extract, "-noenc", "-out", combined)
                    check_pfx_key(combined, name)
                    for option, expected in (("-clcerts", cert), ("-cacerts", root)):
                        output = stem + option + ".pem"
                        run(consumer, *extract, "-nokeys", option, "-out", output)
                        if run(openssl, "x509", "-in", output, "-outform", "DER") != run(
                                openssl, "x509", "-in", expected, "-outform", "DER"):
                            raise RuntimeError(f"Wrong {option} certificate in {archive}")

        peer = f"issue-pfx-{name}-peer-identity.p12"
        csr = f"issue-pfx-{name}.csr"
        run(bhash, "req", "-new", "-key", peer, "-passin", password, "-out", csr)
        check_identity(csr, name, name, request=True)
        ca = f"issue-native-{name}.pem"
        signing = ["-CA", ca, "-CAkey", peer, "-passin", password]
        issued = f"issue-pfx-{name}.crt"
        run(bhash, "x509", "-req", "-in", csr, *signing, "-out", issued)
        verify(issued, ca, identity=False)
        run(bhash, "crl", *signing, "-revoke", issued, "-out", f"issue-pfx-{name}.crl")
        check_revocation(ca, f"issue-pfx-{name}.crl", issued, revoked=True)
        run(bhash, "ca", "-gencrl", "-db", f"issue-{name}-db", *signing, "-out", f"issue-pfx-{name}-db.crl")
        check_crl_signature(ca, f"issue-pfx-{name}-db.crl", name)

        other = f"issue-pfx-{name}-other.pem"
        algorithm = ["-algorithm", "ED25519"]
        if name != "ed":
            curve = "prime256v1" if name == "p256" else "secp384r1"
            algorithm = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + curve]
        run(openssl, "genpkey", *algorithm, "-out", other)
        run(bhash, "pkcs12", "-export", "-inkey", other, "-in", cert, "-passout", password,
            "-out", invalid, reject=True)
        run(bhash, "pkcs12", "-export", "-inkey", key, "-in", root, "-passout", password,
            "-out", invalid, reject=True)
        run(bhash, "pkcs12", "-export", "-inkey", key, "-in", cert, "-certfile", ca,
            "-passout", password, "-out", invalid, reject=True)
        damaged = bytearray(Path(peer).read_bytes())
        damaged[-1] ^= 1
        bad = f"issue-pfx-{name}-bad.p12"
        Path(bad).write_bytes(damaged)
        run(bhash, "pkcs12", "-in", bad, "-passin", password, "-noenc", "-out", invalid, reject=True)
        if Path(invalid).exists():
            raise RuntimeError("Published a rejected PKCS#12 output")
        print(f"PKCS#12 interoperability passed for {name}", flush=True)

    # Build a path through the P-384 intermediate to the Ed25519 root.
    cert = "issue-pfx-chain.pem"
    run(bhash, "x509", "-req", "-in", "issue-native-p256.csr", "-CA", "issue-middle.pem",
        "-CAkey", keys["p384"], "-out", cert)
    run(bhash, "pkcs12", "-export", "-chain", "-in", cert, "-inkey", keys["p256"],
        "-untrusted", "issue-middle.pem", "-CAfile", "issue-native-ed.pem",
        "-passout", password, "-out", "issue-pfx-chain.p12")
    run(openssl, "pkcs12", "-in", "issue-pfx-chain.p12", "-passin", password,
        "-nokeys", "-cacerts", "-out", "issue-pfx-ca.pem")
    run(openssl, "verify", "-CAfile", "issue-native-ed.pem", "-untrusted", "issue-pfx-ca.pem", cert)


def check_cms():
    message = "issue-cms.bin"
    payload = b"CMS mixed signatures\x00\xff\r\n" + bytes(range(256)) * 4
    Path(message).write_bytes(payload)
    roots = "issue-cms-roots.pem"
    Path(roots).write_bytes(b"".join(Path(f"issue-native-{name}.pem").read_bytes() for name in keys))
    extensions = "issue-cms.ext"
    Path(extensions).write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                "extendedKeyUsage=emailProtection\nsubjectKeyIdentifier=hash\n"
                                "authorityKeyIdentifier=keyid\n", encoding="ascii")
    signers = {}
    for serial, (name, issuer) in enumerate(zip(keys, ("p256", "p384", "rsa", "p384")), 101):
        cert = f"issue-cms-{name}.pem"
        ca = "issue-middle.pem" if name == "p256" else f"issue-native-{issuer}.pem"
        run(openssl, "x509", "-req", "-in", f"issue-peer-{name}.csr", "-CA", ca, "-CAkey", keys[issuer], *digest(issuer),
            "-set_serial", str(serial), "-days", "1", "-extfile", extensions, "-out", cert)
        signers[name] = ["-signer", cert, "-inkey", keys[name]]

    def exchange(producer, label, names, form, *options):
        consumer = openssl if producer == bhash else bhash
        path = f"issue-cms-{label}.{form.lower()}"
        pairs = [arg for name in names for arg in signers[name]]
        run(producer, "cms", "-sign", "-binary", "-in", message, *pairs, "-certfile", "issue-middle.pem",
            "-outform", form, "-out", path, *options)
        verify_args = ["cms", "-verify", "-binary", "-inform", form, "-in", path, "-CAfile", roots]
        if "-nodetach" not in options and form != "SMIME":
            verify_args.extend(["-content", message])
        output = path + ".verified"
        run(consumer, *verify_args, "-out", output)
        if Path(output).read_bytes() != payload:
            raise RuntimeError(f"Wrong CMS payload in {path}")
        return path

    for name, md in (("p256", "sha256"), ("p384", "sha384"), ("ed", "sha512")):
        exchange(bhash, name + "-native", [name], "DER")
        exchange(openssl, name + "-peer", [name], "DER", "-md", md, "-nodetach")
        print(f"CMS interoperability passed for {name}", flush=True)

    names = ("ed", "p384", "rsa", "p256")
    mixed = exchange(bhash, "mixed", names, "DER")
    exchange(bhash, "mixed", names, "PEM", "-nodetach")
    smime = exchange(bhash, "mixed", names, "SMIME")
    if b'micalg="sha-256,sha-384,sha-512"' not in Path(smime).read_bytes():
        raise RuntimeError("Missing CMS digest in the S/MIME header")
    exchange(openssl, "peer-mixed", names, "DER", "-md", "sha512")
    exchange(openssl, "peer-mixed", names, "SMIME", "-md", "sha512", "-nodetach")
    exchange(openssl, "peer-curves", ("p384", "p256"), "PEM", "-md", "sha256", "-noattr")
    exchange(bhash, "native-curves", ("p384", "p256"), "DER", "-md", "sha384", "-noattr")
    exchange(bhash, "native-all", names, "DER", "-md", "sha512", "-nodetach")

    raw = "issue-cms-raw.der"
    run(bhash, "cms", "-sign", "-binary", "-noattr", "-in", message, *signers["ed"], "-out", raw)
    if run(bhash, "cms", "-verify", "-in", raw, "-content", message, "-CAfile", roots) != payload:
        raise RuntimeError("Ed25519 direct-content signature failed")

    # The default mixed SignedData contains three distinct digest identifiers.
    der = Path(mixed).read_bytes()
    sha2 = bytes.fromhex("06096086480165030402")
    for number in (1, 2, 3):
        if der.count(sha2 + bytes([number])) < 2:
            raise RuntimeError("Missing CMS digest declaration or signer digest")
    invalid = "issue-cms-rejected.bin"
    verify_args = ["cms", "-verify", "-binary", "-inform", "DER", "-content", message, "-out", invalid]
    for label, damaged in (("signature", der[:-1] + bytes([der[-1] ^ 1])),
                           ("digest", der.replace(sha2 + b"\x03", sha2 + b"\x02", 1))):
        path = f"issue-cms-bad-{label}.der"
        Path(path).write_bytes(damaged)
        run(bhash, *verify_args, "-noverify", "-in", path, reject=True)
    run(bhash, *verify_args, "-in", mixed, "-CAfile", "issue-native-ed.pem", reject=True)
    if run(bhash, "cms", "-verify", "-in", mixed, "-content", message, "-noverify") != payload:
        raise RuntimeError("Mixed CMS signature verification without trust failed")
    run(bhash, "cms", "-sign", "-in", message, "-out", invalid, *signers["ed"], "-md", "sha256", reject=True)
    run(bhash, "cms", "-sign", "-in", message, "-out", invalid, *signers["p384"][:2],
        "-inkey", keys["p256"], reject=True)
    run(bhash, "cms", "-sign", "-in", message, "-out", invalid, *signers["p256"], *signers["p256"], reject=True)

    lists = "issue-cms-crls.pem"
    clean = b"".join(Path(f"issue-{name}-clean.crl").read_bytes() for name in keys)
    clean += Path("middle.crl").read_bytes()
    Path(lists).write_bytes(clean)
    crl_args = ["cms", "-verify", "-binary", "-in", mixed, "-content", message,
                "-CAfile", roots, "-CRLfile", lists, "-crl_check_all"]
    if run(bhash, *crl_args) != payload:
        raise RuntimeError("CMS CRL verification changed the signed content")
    run(bhash, "crl", "-CA", "issue-native-p384.pem", "-CAkey", keys["p384"], "-revoke",
        "issue-cms-ed.pem", "-out", "issue-cms-revoked.crl")
    Path(lists).write_bytes(clean + Path("issue-cms-revoked.crl").read_bytes())
    run(bhash, *crl_args, "-out", invalid, reject=True)
    if Path(invalid).exists():
        raise RuntimeError("Failed CMS operation published output")


def check_cms_encryption():
    message = "issue-cms-encrypt.bin"
    payload = b"CMS authenticated encryption\x00\xff\r\n" + bytes(range(256)) * 5
    Path(message).write_bytes(payload)
    recipients = {}
    for name in ("rsa", "p256", "p384"):
        cert = f"issue-cms-recipient-{name}.pem"
        usage = "keyEncipherment" if name == "rsa" else "keyAgreement"
        run(openssl, "req", "-new", "-x509", "-key", keys[name], "-subj", f"/CN=Recipient-{name}",
            "-days", "1", "-addext", "keyUsage=critical," + usage, "-out", cert)
        recipients[name] = (cert, keys[name])
    # A second P-256 recipient exercises key-only selection within one curve.
    second = "issue-cms-recipient-second.pem"
    other = "issue-pfx-p256-other.pem"
    run(openssl, "req", "-new", "-x509", "-key", other, "-subj", "/CN=Second", "-days", "1", "-out", second)
    recipients["second"] = (second, other)

    def exchange(producer, label, names, form, *options):
        consumer = openssl if producer == bhash else bhash
        path = f"issue-envelope-{label}.{form.lower()}"
        args = ["cms", "-encrypt", "-binary", "-aes-256-gcm", "-in", message, "-outform", form, "-out", path]
        for name in names:
            args.extend(["-recip", recipients[name][0]])
        run(producer, *args, *options)
        for name in names:
            cert, key = recipients[name]
            output = path + "." + name
            args = ["cms", "-decrypt", "-binary", "-inform", form, "-in", path, "-inkey", key]
            run(consumer, *args, "-recip", cert, "-out", output)
            if Path(output).read_bytes() != payload:
                raise RuntimeError(f"{name} recovered different content from {path}")
            if consumer == bhash:
                run(bhash, *args, "-out", output + ".key")
                if Path(output + ".key").read_bytes() != payload:
                    raise RuntimeError(f"Key-only decryption failed for {name} in {path}")
        return path

    for name, md in (("p256", "sha256"), ("p384", "sha384")):
        path = exchange(bhash, name + "-native", [name], "DER")
        exchange(openssl, name + "-peer", [name], "DER", "-keyopt", "ecdh_kdf_md:" + md)
        exchange(openssl, name + "-default", [name], "DER")
        run(bhash, "cms", "-decrypt", "-in", path, "-inkey", f"issue-sec1-{name}.pem",
            "-out", path + ".sec1")
        if Path(path + ".sec1").read_bytes() != payload:
            raise RuntimeError(f"SEC1 key failed for {name}")
        print(f"CMS encryption interoperability passed for {name}", flush=True)

    names = ("p384", "rsa", "p256", "second")
    mixed = exchange(bhash, "mixed", names, "DER")
    exchange(openssl, "peer-mixed", names, "DER")
    exchange(bhash, "mixed", names, "PEM")
    exchange(openssl, "peer-mixed", names, "SMIME")
    exchange(bhash, "mixed", names, "SMIME")
    exchange(openssl, "peer-mixed", names, "PEM")
    exchange(openssl, "peer-sha512", ["p256"], "DER", "-keyopt", "ecdh_kdf_md:sha512")

    der = Path(mixed).read_bytes()
    if der.count(bytes.fromhex("060960864801650304012d")) != 3:
        raise RuntimeError("Expected a separate AES-256 wrap for each EC recipient")
    if der.count(bytes.fromhex("06062b8104010b01")) != 2 or der.count(bytes.fromhex("06062b8104010b02")) != 1:
        raise RuntimeError("Wrong ECDH digest identifiers")
    invalid = "issue-envelope-rejected.bin"
    for cert in ("issue-cms-p256.pem", "issue-cms-p384.pem", "issue-cms-ed.pem"):
        run(bhash, "cms", "-encrypt", "-aes-256-gcm", "-in", message, "-recip", cert,
            "-out", invalid, reject=True)
    for cert, key in ((recipients["p256"][0], keys["p384"]), (recipients["p384"][0], keys["rsa"]),
                      ("issue-cms-p256.pem", keys["p256"])):
        run(bhash, "cms", "-decrypt", "-in", mixed, "-recip", cert, "-inkey", key,
            "-out", invalid, reject=True)
    run(bhash, "cms", "-decrypt", "-in", mixed, "-inkey", "issue-pfx-p384-other.pem", "-out", invalid, reject=True)
    if Path(invalid).exists():
        raise RuntimeError("Rejected CMS operation published output")

    path = "issue-envelope-p256-native.der"
    der = Path(path).read_bytes()
    point = der.index(bytes.fromhex("03420004")) + 4
    wrapped = der.index(bytes.fromhex("0428"), point + 64) + 2
    for label, damaged in (("point", der[:point] + bytes(64) + der[point + 64:]),
                           ("wrap", der[:wrapped] + bytes([der[wrapped] ^ 1]) + der[wrapped + 1:]),
                           ("tag", der[:-1] + bytes([der[-1] ^ 1]))):
        bad = f"issue-envelope-bad-{label}.der"
        Path(bad).write_bytes(damaged)
        Path(invalid).write_bytes(b"previous output")
        run(bhash, "cms", "-decrypt", "-in", bad, "-inkey", keys["p256"], "-out", invalid, reject=True)
        if Path(invalid).read_bytes() != b"previous output":
            raise RuntimeError(f"Failed decryption overwrote output for {label}")


prepare()
check_matrix()
check_chain()
check_failures()
print("Mixed-key req and x509 issuance interoperability passed with OpenSSL", flush=True)
check_crls()
print("Mixed-key ca and crl interoperability passed with OpenSSL", flush=True)
check_pfx()
print("Mixed-key PKCS#12 interoperability passed with OpenSSL", flush=True)
check_cms()
print("Mixed-key CMS interoperability passed with OpenSSL", flush=True)
check_cms_encryption()
print("Mixed RSA and EC CMS encryption interoperability passed with OpenSSL", flush=True)
