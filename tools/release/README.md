# BhashOpenSSL static libraries

Use the archive for your operating system and architecture. The `include` directory
contains the native C header and the English OpenSSL-compatible headers.
The `lib` directory contains two static libraries. The compatibility library
includes the native core. Link one library per application and use the
included headers ahead of any system OpenSSL headers.

The examples below use only files from this ZIP and the host C toolchain.
The `BUILD.txt` file identifies the source revision.

## Linux x86-64 and ARM64

From the extracted directory, use a C17 compiler and the system C runtime.

```sh
cc -std=c17 -Iinclude examples/native.c lib/libbhashopenssl.a -o native
cc -std=c17 -Iinclude examples/compat.c lib/libbhashopenssl_compat.a -o compat
./native
./compat
```

## Windows x86-64

Use an x64 Developer Command Prompt with MSVC and the Windows SDK.

```bat
cl /std:c17 /Iinclude examples\native.c lib\bhashopenssl.lib kernel32.lib bcrypt.lib ws2_32.lib advapi32.lib crypt32.lib shell32.lib
cl /std:c17 /Iinclude examples\compat.c lib\bhashopenssl-compat.lib kernel32.lib bcrypt.lib ws2_32.lib advapi32.lib crypt32.lib shell32.lib
native.exe
compat.exe
```

The native example checks a memory BIO. The compatibility example verifies
a SHA-256 digest. For the CLI, download the standalone executable from the
[release page](https://github.com/bhashitva/bhash-openssl/releases).
