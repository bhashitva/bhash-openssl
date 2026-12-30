"""Compare the Bhash capability inventory with the OpenSSL 3.5 CLI."""

import re
import subprocess
import sys

bhash, openssl = sys.argv[1:]


def run(tool, *args, reject=False):
    result = subprocess.run([tool, *args], capture_output=True, timeout=15)
    if reject:
        if result.returncode != 1 or result.stdout:
            raise RuntimeError(f"Accepted invalid list arguments: {args}")
    elif result.returncode:
        raise RuntimeError(f"{tool} failed {args}: {result.stderr!r}")
    return result.stdout.decode("ascii").replace("\r\n", "\n")


def listing(tool, *args):
    return run(tool, "list", *args)


def check_commands():
    names = listing(bhash, "-1", "-commands").splitlines()
    if names != sorted(set(names)) or any(" " in name for name in names):
        raise RuntimeError("Invalid single-column command list")
    if names != listing(bhash, "-standard-commands").split():
        raise RuntimeError("Command aliases disagree")
    banner = run(bhash, "-help").splitlines()[0].split(": ", 1)[1].split(" | ")
    if set(names) != set(banner) or not {"list", "kdf", "mac", "ocsp", "pkcs8"} <= set(names):
        raise RuntimeError("Command inventory differs from CLI help")
    if not set(names) <= set(listing(openssl, "-1", "-commands").splitlines()):
        raise RuntimeError("Unexpected standard command name")
    for name in names:
        rows = listing(bhash, "-options", name).splitlines()
        if rows[-1] != "- -" or len(rows) != len(set(rows)) or any(
            not re.fullmatch(r"[a-zA-Z0-9_-]+ [a-zA-Z<>-]", row) for row in rows
        ):
            raise RuntimeError(f"Invalid option list for {name}")
        if name in ("mac", "kdf", "pkcs8", "genpkey", "pkey", "pkeyutl"):
            peer = set(listing(openssl, "-options", name).splitlines())
            if not set(rows) <= peer:
                raise RuntimeError(f"Different {name} option types: {set(rows) - peer}")
    help_text = listing(bhash, "-help")
    for row in listing(bhash, "-options", "list").splitlines():
        flag = row.split()[0]
        if flag not in ("help", "-") and "-" + flag not in help_text:
            raise RuntimeError(f"Missing help for {flag}")


def algorithm_names(output):
    return [line.split(" @ ")[0].strip() for line in output.splitlines() if " @ " in line]


def check_algorithms():
    families = {
        "-digest-algorithms": {"SHA1", "SHA256", "SHA384", "SHA512", "SHA3-256", "SHAKE128"},
        "-cipher-algorithms": {"AES-128-CBC", "AES-256-GCM", "ChaCha20-Poly1305"},
        "-mac-algorithms": {"HMAC"},
        "-kdf-algorithms": {"HKDF", "PBKDF2"},
        "-kem-algorithms": {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"},
        "-key-exchange-algorithms": {"ECDH", "X25519"},
        "-signature-algorithms": {"RSA", "ECDSA", "ED25519", "ML-DSA-65", "SLH-DSA-SHAKE-256f"},
        "-key-managers": {"RSA", "EC", "X25519", "ED25519", "ML-KEM-768", "ML-DSA-44"},
        "-asymcipher-algorithms": {"RSA"},
    }
    combined = listing(bhash, "-all-algorithms")
    for flag, required in families.items():
        output = listing(bhash, flag)
        names = algorithm_names(output)
        if not required <= set(names) or len(names) != len(set(names)) or output not in combined:
            raise RuntimeError(f"Incomplete {flag}")
        # OpenSSL includes OIDs, aliases and provider-specific details.
        peer = listing(openssl, flag).lower()
        for name in names:
            if name.lower() not in peer:
                raise RuntimeError(f"OpenSSL does not list {name} in {flag}")
    for flag, name in (("-digest-algorithms", "SHA256"), ("-mac-algorithms", "HMAC"),
                       ("-kdf-algorithms", "PBKDF2"), ("-kem-algorithms", "ML-KEM-768")):
        selected = listing(bhash, flag, "-select", name.lower())
        if algorithm_names(selected) != [name]:
            raise RuntimeError(f"Incorrect filter for {name}")
        if name.lower() not in listing(openssl, flag, "-select", name).lower():
            raise RuntimeError(f"OpenSSL filter failed for {name}")
    if algorithm_names(listing(bhash, "-select", "no-such-name", "-all-algorithms")):
        raise RuntimeError("Unknown selection returned an algorithm")
    if "implementation: built-in" not in listing(bhash, "-verbose", "-mac-algorithms"):
        raise RuntimeError("Missing verbose details")
    if "BhashOpenSSL" not in listing(bhash, "-providers"):
        raise RuntimeError("Missing implementation information")
    if listing(bhash, "-public-key-algorithms") != listing(bhash, "-key-managers"):
        raise RuntimeError("Public key inventory disagrees with key managers")
    if not families["-signature-algorithms"] <= set(algorithm_names(listing(bhash, "-public-key-methods"))):
        raise RuntimeError("Missing public key methods")


def check_tls():
    for version, expected in (("-tls1_2", {"X25519", "secp256r1"}),
                              ("-tls1_3", {"X25519", "MLKEM512", "MLKEM768", "MLKEM1024",
                                           "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})):
        groups = listing(bhash, "-tls-groups", version).strip().split(":")
        peer = listing(openssl, "-tls-groups", version).strip().lower().split(":")
        if set(groups) != expected or len(groups) != len(expected) or not {g.lower() for g in groups} <= set(peer):
            raise RuntimeError(f"Unexpected {version} group list: {groups}")
    if listing(bhash, "-tls-groups") != listing(bhash, "-tls-groups", "-tls1_3"):
        raise RuntimeError("Default group list is not TLS 1.3")
    if "P-256" not in listing(bhash, "-tls1_2", "-all-tls-groups").strip().split(":"):
        raise RuntimeError("Missing group alias")
    names = listing(bhash, "-tls-signature-algorithms").strip().split(":")
    peer = listing(openssl, "-tls-signature-algorithms").lower().strip().split(":")
    if not set(names) <= set(peer) or "ed25519" not in names:
        raise RuntimeError(f"Unexpected TLS signature names: {names}")


check_commands()
check_algorithms()
check_tls()
for args in ([], ["-bogus"], ["-select"], ["-options"], ["-options", "missing"],
             ["-commands", "-1"], ["-tls1_2"], ["-tls-groups", "-tls1_2", "-tls1_3"],
             ["-commands", "-options", "missing"], ["-verbose"]):
    run(bhash, "list", *args, reject=True)
print("CLI list command, options, algorithm and TLS interoperability passed with OpenSSL", flush=True)
