"""Package the verified build and run both examples from the extracted ZIP."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "tools" / "release"
WINDOWS = sys.platform == "win32"
PLATFORM = "windows-x86_64" if WINDOWS else {"x86_64": "linux-x86_64", "aarch64": "linux-arm64"}[os.uname().machine]
SUFFIX = ".exe" if WINDOWS else ""
BUILD = ROOT / "build" / "windows" if WINDOWS else ROOT / "build"
LIBRARIES = {
    "native": "bhashopenssl.lib" if WINDOWS else "libbhashopenssl.a",
    "compat": "bhashopenssl-compat.lib" if WINDOWS else "libbhashopenssl_compat.a",
}


def package_library(path):
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        archive.write(ROOT / "include" / "bhashopenssl.h", "include/bhashopenssl.h")
        for header in sorted((ROOT / "compat" / "include" / "openssl").glob("*.h")):
            archive.write(header, "include/openssl/" + header.name)
        for name, library in LIBRARIES.items():
            archive.write(BUILD / library, "lib/" + library)
            archive.write(EXAMPLES / (name + ".c"), "examples/" + name + ".c")
        archive.write(EXAMPLES / "README.md", "README.md")
        archive.writestr("BUILD.txt", f"Platform: {PLATFORM}\nCommit: {os.environ['GITHUB_SHA']}\n")


def verify_package(path, cli):
    with tempfile.TemporaryDirectory(prefix="BhashOpenSSL package ") as directory:
        with ZipFile(path) as archive:
            archive.extractall(directory)
        if WINDOWS:
            compiler = [r"C:\Program Files\LLVM\bin\clang.exe", "--target=x86_64-pc-windows-msvc",
                        "-fuse-ld=lld"]
            libraries = ["-lkernel32", "-lbcrypt", "-lws2_32", "-ladvapi32", "-lcrypt32", "-lshell32"]
        else:
            compiler = ["cc"]
            libraries = []
        for name, library in LIBRARIES.items():
            executable = Path(directory) / (name + SUFFIX)
            command = [*compiler, "-std=c17", "-Wall", "-Wextra", "-Werror", "-Iinclude",
                       f"examples/{name}.c", f"lib/{library}", *libraries, "-o", str(executable)]
            subprocess.run(command, cwd=directory, check=True)
            subprocess.run([executable], cwd=directory, check=True, timeout=15)
        # Keep the executable away from the build directory and reference DLLs.
        standalone = Path(directory) / cli.name
        shutil.copy2(cli, standalone)
        subprocess.run([standalone, "rand", "-help"], cwd=directory, check=True, timeout=15)
    print(f"Verified release downloads for {PLATFORM}")


if __name__ == "__main__":
    if sys.platform not in ("win32", "linux"):
        raise SystemExit("Unsupported release platform")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    cli = dist / f"bhash-openssl-{PLATFORM}{SUFFIX}"
    library = dist / f"bhash-openssl-lib-{PLATFORM}.zip"
    shutil.copy2(BUILD / ("bhash-openssl" + SUFFIX), cli)
    package_library(library)
    verify_package(library, cli)
