"""Exercise the OCSP CLI against the OpenSSL CA and responder fixtures."""

import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

bhash, openssl = sys.argv[1:]
issuer = "cms-sign-issuer.pem"
leaf = "cms-signer.pem"
roots = "cms-sign-roots.pem"
target = ["-issuer", issuer, "-cert", leaf]
trust = ["-CAfile", roots]
responder = ["-index", "cms-ocsp-good.txt", "-CA", issuer, "-rsigner", "cms-ocsp.pem",
             "-rkey", "cms-ocsp.key", "-rmd", "sha256", "-ndays", "1", "-resp_key_id"]


def ocsp(tool, *options, reject=False):
    result = subprocess.run([tool, "ocsp", *options], capture_output=True, timeout=15)
    if reject:
        if result.returncode != 1 or b"Response verify OK" in result.stderr:
            raise RuntimeError(f"Accepted invalid OCSP input {options}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {options}: {result.stderr!r}")
    return result


def check_status(options, expected, label):
    result = ocsp(bhash, *options)
    if b"Response verify OK" not in result.stderr or f"{label}: {expected}".encode() not in result.stdout:
        raise RuntimeError(f"Unexpected OCSP result {result.stdout!r} {result.stderr!r}")


def check_requests():
    help_text = ocsp(bhash, "-help").stdout
    if any(flag not in help_text for flag in (b"-reqout", b"-respin", b"-url")):
        raise RuntimeError("Missing OCSP help")
    for digest in ("-sha1", "-sha256"):
        for label, subject in (("leaf", ["-cert", leaf]), ("decimal", ["-serial", "1"]),
                               ("hex", ["-serial", "0x80FF"]), ("large", ["-serial", "0x" + "ff" * 20])):
            path = f"ocsp-{digest[1:]}-{label}"
            args = ["-issuer", issuer, digest, *subject, "-no_nonce", "-reqout"]
            ocsp(bhash, *args, path + ".req")
            ocsp(openssl, *args, path + ".ref")
            if Path(path + ".req").read_bytes() != Path(path + ".ref").read_bytes():
                raise RuntimeError(f"DER request differs for {path}")
            text = ocsp(bhash, "-reqin", path + ".ref", "-req_text", "-reqout", path + ".copy").stdout
            if b"Certificate ID:" not in text or digest[1:].encode() not in text:
                raise RuntimeError(f"Incorrect request inspection for {path}")
            if Path(path + ".copy").read_bytes() != Path(path + ".ref").read_bytes():
                raise RuntimeError(f"Request copy changed for {path}")

    # Both sides must accept an independently generated nonce and detect
    # a response bound to a different request for the same certificate.
    for tool, prefix in ((bhash, "native"), (openssl, "peer")):
        request = prefix + ".req"
        response = prefix + ".resp"
        ocsp(tool, *target, "-reqout", request)
        parsed = ocsp(openssl, "-reqin", request, "-req_text").stdout
        if b"OCSP Nonce" not in parsed:
            raise RuntimeError(f"{prefix} missing nonce")
        ocsp(openssl, *responder, "-reqin", request, "-respout", response)
        check_status(["-issuer", issuer, "-reqin", request, "-respin", response, *trust], "good", request)
    ocsp(bhash, "-issuer", issuer, "-reqin", "native.req", "-respin", "peer.resp",
         *trust, "-respout", "rejected.der", reject=True)
    ocsp(bhash, "-issuer", issuer, "-reqin", "native.req", "-respin", "cms-ocsp-signer.der",
         *trust, reject=True)
    ocsp(bhash, "-issuer", issuer, "-reqin", "native.req", "-cert", "cms-signer2.pem",
         "-reqout", "rejected.der", reject=True)
    if Path("rejected.der").exists():
        raise RuntimeError("Published a rejected request or response")


def check_responses():
    check_status([*target, "-sha256", "-respin", "cms-ocsp-signer.der", *trust,
                  "-no_nonce", "-respout", "ocsp-copy.der"], "good", leaf)
    if Path("ocsp-copy.der").read_bytes() != Path("cms-ocsp-signer.der").read_bytes():
        raise RuntimeError("Response copy changed")
    ocsp(openssl, "-respin", "ocsp-copy.der", "-issuer", issuer, "-sha256", "-cert", leaf,
         "-verify_other", issuer, "-no_nonce", *trust)
    ocsp(bhash, *target, "-sha256", "-respin", "ocsp-copy.der", *trust, "-text", "-out", "ocsp-report.txt")
    report = Path("ocsp-report.txt").read_bytes()
    if any(part not in report for part in (b"OCSP Request Data", b"OCSP Response Data", b"Cert Status: good")):
        raise RuntimeError("Incomplete verified report")
    inspection = ocsp(bhash, "-respin", "ocsp-copy.der", "-text", "-noverify").stdout
    if b"verification skipped" not in inspection or b"Unverified status: good" not in inspection:
        raise RuntimeError("Unverified response was not labeled")
    other = ["-issuer", "cms-sign-issuer2.pem", "-cert", "cms-signer2.pem", *trust]
    for status, fixture in (("good", "signer2"), ("revoked", "revoked-signer"), ("unknown", "unknown")):
        check_status([*other, "-respin", f"cms-ocsp-{fixture}.der"], status, "cms-signer2.pem")
    check_status(["-issuer", issuer, "-serial", "1", "-sha256", "-respin", "ocsp-copy.der", *trust],
                 "good", "1")
    for fixture in ("badsig", "no-expiry", "unauthorized", "signer"):
        ocsp(bhash, *other, "-respin", f"cms-ocsp-{fixture}.der", "-respout", "rejected.der", reject=True)
    ocsp(bhash, "-issuer", issuer, "-reqin", "ocsp-sha1-leaf.ref", "-respin", "ocsp-copy.der", *trust, reject=True)
    ocsp(bhash, *target, "-sha256", "-respin", "ocsp-copy.der", "-CAfile", "cms-sign-ca2.pem", reject=True)
    ocsp(bhash, "-issuer", issuer, "-serial", "2", "-sha256", "-respin", "ocsp-copy.der", *trust, reject=True)
    if Path("rejected.der").exists():
        raise RuntimeError("Published an unverified response")


class Responder(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/ocsp" or self.headers.get_content_type() != "application/ocsp-request":
            self.send_error(400)
            return
        Path("http.req").write_bytes(self.rfile.read(int(self.headers["Content-Length"])))
        ocsp(openssl, *responder, "-reqin", "http.req", "-respout", "http.der")
        data = Path("http.der").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/ocsp-response")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def check_http():
    # Bind only to loopback. OpenSSL constructs and signs the actual response.
    with HTTPServer(("127.0.0.1", 0), Responder) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/ocsp"
            check_status([*target, "-sha256", "-url", url, *trust, "-timeout", "10",
                          "-reqout", "sent.req", "-respout", "received.der"], "good", leaf)
        finally:
            server.shutdown()
            worker.join()
    for local, peer in (("sent.req", "http.req"), ("received.der", "http.der")):
        if Path(local).read_bytes() != Path(peer).read_bytes():
            raise RuntimeError("HTTP transaction did not match the recorded DER files")


def check_invalid():
    for options in (["-issuer", issuer], ["-cert", leaf], [*target, "-serial", "1"],
                    [*target, "-sha1", "-sha256"], [*target, "-nonce", "-no_nonce"],
                    [*target, "-serial", "0x1"], ["-issuer", issuer, "-serial", "0"],
                    ["-issuer", issuer, "-serial", "0xZZ"], ["-issuer", issuer, "-serial", "0x" + "ff" * 21],
                    [*target, "-url", "file:///tmp/ocsp"], [*target, "-respin", "ocsp-copy.der", "-url", "http://localhost"],
                    [*target, "-respin", "ocsp-copy.der", "-noverify"], ["-reqin", "missing.req"]):
        ocsp(bhash, *options, "-reqout", "rejected.req", reject=True)
    for suffix, path in (("reqin", "native.req"), ("respin", "ocsp-copy.der")):
        original = Path(path).read_bytes()
        for invalid in (original[:-1], original + b"\x00"):
            Path("bad.der").write_bytes(invalid)
            ocsp(bhash, *target, "-" + suffix, "bad.der", *trust, "-reqout", "rejected.req", reject=True)
    if Path("rejected.req").exists():
        raise RuntimeError("Published invalid input")
    ocsp(bhash, *target, "-reqout", "ocsp-existing.req")
    old = Path("ocsp-existing.req").read_bytes()
    ocsp(bhash, *target, "-reqout", "ocsp-existing.req", reject=True)
    if Path("ocsp-existing.req").read_bytes() != old:
        raise RuntimeError("Overwrote an existing file")


check_requests()
check_responses()
check_http()
check_invalid()
print("OCSP CLI request, response and HTTP interoperability passed with OpenSSL", flush=True)
