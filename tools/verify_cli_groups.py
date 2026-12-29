"""Check the CLI's TLS 1.3 and QUIC group negotiation with OpenSSL 3.5."""

import re
import socket
import subprocess
import sys
import time
from pathlib import Path

pki, openssl, quic_reference, leaf, issuer = sys.argv[1:]
identity = ["-cert", "compat-chain.pem", "-key", "compat-key.pem"]
trust = ["-CAfile", "compat-ca.pem", "-servername", "server.example.test",
         "-verify_hostname", "server.example.test", "-verify_return_error"]
request = b"GET / HTTP/1.0\r\n\r\n"
hybrid = "X25519MLKEM768"
# The peer's observations distinguish a predicted share from a successful retry.
client_cases = [
    ("first", "X25519:MLKEM768", "MLKEM768", 2),
    ("both", "*X25519:*MLKEM768", "MLKEM768", 1),
    ("marked", "MLKEM1024:*X25519:*MLKEM768", "MLKEM1024", 2),
    ("preset", "DEFAULT", "X25519", 1),
    ("four", "*X25519:*MLKEM512:*MLKEM768:*X25519MLKEM768", hybrid, 1),
]
server_cases = [
    ("preference", hybrid + ":X25519", "*X25519:*X25519MLKEM768", hybrid, 1),
    ("fallback", hybrid + ":X25519", "X25519:X25519MLKEM768", "X25519", 1),
    ("tier", hybrid + "/X25519", "X25519:X25519MLKEM768", hybrid, 2),
    ("retry", "MLKEM768:MLKEM1024", "X25519:MLKEM1024:MLKEM768", "MLKEM768", 2),
]


def check_invalid(options):
    invalid = ["X25519:", ":X25519", "X25519//MLKEM768", "X25519:*X25519",
               "*", "P-256", "X25519:unknown", "MLKEM512/"]
    for command in ("s_client", "s_server"):
        for groups in invalid:
            result = subprocess.run([pki, command, *options, "-groups", groups, *identity],
                                    capture_output=True, timeout=5)
            if result.returncode != 1:
                raise RuntimeError(f"{command} accepted invalid groups {groups}")
    too_many = "*X25519:*MLKEM512:*MLKEM768:*MLKEM1024:*X25519MLKEM768"
    result = subprocess.run([pki, "s_client", *options, "-groups", too_many],
                            capture_output=True, timeout=5)
    if result.returncode != 1:
        raise RuntimeError("s_client accepted five initial shares")


def exchange(label, server, client, data, port=None):
    # Separate files prevent a previous listener's port from being reused.
    log, err = Path(label + ".log"), Path(label + ".err")
    with log.open("wb") as out, err.open("wb") as errors:
        process = subprocess.Popen(server, stdin=subprocess.DEVNULL, stdout=out, stderr=errors)
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError("listener stopped before accepting a connection")
                if port is not None:
                    if b"ACCEPT" in log.read_bytes():
                        break
                else:
                    match = re.search(rb"^(?:ACCEPT )?(\d+)\r?\n", log.read_bytes() + err.read_bytes(), re.M)
                    if match:
                        port = int(match.group(1))
                        break
                time.sleep(0.025)
            else:
                raise RuntimeError("listener did not announce its port")
            result = subprocess.run([*client, "-connect", f"127.0.0.1:{port}"],
                                    input=data, capture_output=True, timeout=20)
            if result.returncode:
                raise RuntimeError(result.stderr.decode(errors="replace"))
            if process.wait(timeout=15):
                raise RuntimeError("listener failed")
            return result.stdout, result.stderr
        except Exception as error:
            trace = Path(label + ".msg")
            messages = []
            if trace.exists():
                messages = [line for line in trace.read_text().splitlines() if "Handshake" in line]
            raise RuntimeError(f"{label} failed: {error}\n{err.read_text(errors='replace')}\n{messages}") from error
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def check_trace(label, expected):
    trace = Path(label + ".msg").read_text(errors="replace")
    count = trace.count("ClientHello")
    if count != expected or "ServerHello" not in trace:
        raise RuntimeError(f"{label} expected {expected} ClientHellos, saw {count}")


def check_client(protocol, options, case):
    name, groups, selected, hellos = case
    label = f"groups-{protocol}-client-{name}"
    port = None
    if protocol == "QUIC":
        server = [quic_reference, "compat-chain.pem", "compat-key.pem", selected]
        data = b"bhash-quic\n"
    else:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = [openssl, "s_server", *options, "-accept", f"127.0.0.1:{port}",
                  "-www", "-naccept", "1", "-groups", selected, "-cert", leaf,
                  "-cert_chain", issuer, "-key", "compat-key.pem",
                  "-msg", "-msgfile", label + ".msg"]
        data = request
    client = [pki, "s_client", *options, "-groups", groups, *trust,
              "-no_ign_eof" if protocol == "QUIC" else "-ign_eof"]
    reply, details = exchange(label, server, client, data, port)
    expected = b"openssl-quic" if protocol == "QUIC" else b"HTTP/1.0 200"
    if expected not in reply or f"Group: {selected}".encode() not in details.splitlines():
        raise RuntimeError(f"{label} unexpected response: {reply!r} {details!r}")
    if protocol == "QUIC":
        reference = Path(label + ".err").read_text().lower().splitlines()
        if f"clienthellos: {hellos}" not in reference or f"group: {selected.lower()}" not in reference:
            raise RuntimeError(f"{label} incorrect OpenSSL handshake: {reference}")
    else:
        check_trace(label, hellos)


def check_server(protocol, options, case):
    name, groups, offered, selected, hellos = case
    label = f"groups-{protocol}-server-{name}"
    server = [pki, "s_server", *options, "-accept", "127.0.0.1:0", "-naccept", "1",
              "-www", "-groups", groups, *identity]
    client = [openssl, "s_client", *options, "-groups", offered, *trust,
              "-quiet", "-ign_eof", "-msg", "-msgfile", label + ".msg"]
    reply, _ = exchange(label, server, client, request)
    if b"HTTP/1.0 200" not in reply or f"Group: {selected}".encode() not in reply.splitlines():
        raise RuntimeError(f"{label} unexpected response: {reply!r}")
    check_trace(label, hellos)


for protocol, option in (("TLS 1.3", "-tls1_3"), ("QUIC", "-quic")):
    options = [option, "-alpn", "bhash-test", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    check_invalid(options)
    for case in client_cases:
        check_client(protocol, options, case)
    for case in server_cases:
        check_server(protocol, options, case)
    print(f"{protocol} CLI group lists passed in both directions", flush=True)
