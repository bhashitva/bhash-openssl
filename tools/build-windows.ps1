param(
    [string] $CompilerJar = $env:BHASH_COMPILER_JAR,
    [string] $LlvmBin = $env:BHASH_LLVM_BIN,
    [string] $SdkLib = $env:BHASH_WINDOWS_SDK_UM_LIB,
    [switch] $TestDrivers
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This build requires Windows x86-64.' }
if (!$CompilerJar) { throw 'Set BHASH_COMPILER_JAR to the Bhash 0.34.0 compiler JAR.' }
$CompilerJar = (Resolve-Path -LiteralPath $CompilerJar).Path
if (!$LlvmBin) {
    $clangCommand = Get-Command clang.exe -ErrorAction SilentlyContinue
    if ($clangCommand) { $LlvmBin = Split-Path $clangCommand.Source }
    else { $LlvmBin = Join-Path $env:ProgramFiles 'LLVM/bin' }
}
if (!$SdkLib) {
    $sdkRoot = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Windows Kits/10/Lib'
    $sdk = Get-ChildItem -LiteralPath $sdkRoot -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'um/x64/kernel32.lib') } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (!$sdk) { throw 'Install the Windows SDK or set BHASH_WINDOWS_SDK_UM_LIB.' }
    $SdkLib = Join-Path $sdk.FullName 'um/x64'
}
function Invoke-Native([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with status $LASTEXITCODE." }
}
$clang = Join-Path $LlvmBin 'clang.exe'
$linker = Join-Path $LlvmBin 'lld-link.exe'
$librarian = Join-Path $LlvmBin 'llvm-lib.exe'
$windowsSources = @('src/windows_platform.bhash','src/windows_socket.bhash','src/windows_file.bhash')
Push-Location (Join-Path $PSScriptRoot '..')
try {
    New-Item -ItemType Directory -Force build/windows | Out-Null
    $directory = 'build/windows'
    foreach ($name in @('library','pki')) {
        $sources = @(Get-Content src/library_sources.txt) + $windowsSources
        $exports = 'src/exports.txt'
        if ($name -eq 'pki') {
            $exports = 'src/windows_pki_exports.txt'
            $sources += @(Get-Content src/pki_sources.txt) + 'src/windows_start.bhash'
        }
        Invoke-Native 'java' @('-Dfile.encoding=UTF-8','--class-path',$CompilerJar,
            'tools/EmitStatic.java',($sources -join ','),$exports,"$directory/$name.ll",'windows')
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-O2','-ffunction-sections',
            '-mllvm','-disable-loop-idiom-all','-c',"$directory/$name.ll",'-o',"$directory/$name.obj")
    }
    Invoke-Native $librarian @("/out:$directory/bhashopenssl.lib","$directory/library.obj")
    $compatObjects = @()
    foreach ($source in Get-ChildItem -Path compat -Filter '*.c' -File) {
        $object = "$directory/compat-$($source.BaseName).obj"
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
            '-Icompat/include','-Iinclude','-c',$source.FullName,'-o',$object)
        $compatObjects += $object
    }
    Invoke-Native $librarian (@("/out:$directory/bhashopenssl-compat.lib","$directory/library.obj") + $compatObjects)
    $libraries = @("/libpath:$SdkLib",'kernel32.lib','bcrypt.lib','ws2_32.lib','advapi32.lib','crypt32.lib','shell32.lib')
    $link = @('/nodefaultlib','/machine:x64','/subsystem:console','/opt:ref')
    Invoke-Native $linker ($link + @(
        '/entry:bhash_windows_start',"/out:$directory/bhash-openssl.exe","$directory/pki.obj"
    ) + $libraries)
    if ($TestDrivers) {
        $sources = @(Get-Content src/library_sources.txt) + $windowsSources + 'tests/quic_tls_adapter.bhash'
        Get-Content src/exports.txt,tests/quic_tls_exports.txt | Set-Content -Encoding utf8 "$directory/quic_tls_exports.txt"
        Invoke-Native 'java' @('-Dfile.encoding=UTF-8','--class-path',$CompilerJar,
            'tools/EmitStatic.java',($sources -join ','),"$directory/quic_tls_exports.txt","$directory/quic_tls.ll",'windows')
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-O2','-ffunction-sections',
            '-mllvm','-disable-loop-idiom-all','-c',"$directory/quic_tls.ll",'-o',"$directory/quic_tls.obj")
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
            '-fuse-ld=lld','-Iinclude','tests/quic.c',"$directory/bhashopenssl.lib",'-o',"$directory/quic.exe",
            '-Xlinker',"/libpath:$SdkLib",'-lkernel32','-lbcrypt','-lws2_32','-ladvapi32','-lcrypt32','-lshell32')
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
            '-fuse-ld=lld','-Iinclude','tests/dtls12.c',"$directory/bhashopenssl.lib",'-o',"$directory/dtls12.exe",
            '-Xlinker',"/libpath:$SdkLib",'-lkernel32','-lbcrypt','-lws2_32','-ladvapi32','-lcrypt32','-lshell32')
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
            '-fuse-ld=lld','-Icompat/include','-Iinclude','tests/dtls_compat.c',"$directory/bhashopenssl-compat.lib",'-o',"$directory/dtls-compat.exe",
            '-Xlinker',"/libpath:$SdkLib",'-lkernel32','-lbcrypt','-lws2_32','-ladvapi32','-lcrypt32','-lshell32')
        Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
            '-fuse-ld=lld','-Icompat/include','-Iinclude','tests/openssl_compat.c','tests/openssl_compat_tcp.c',
            "$directory/bhashopenssl-compat.lib",'-o',"$directory/compat.exe",
            '-Xlinker',"/libpath:$SdkLib",'-lkernel32','-lbcrypt','-lws2_32','-ladvapi32','-lcrypt32','-lshell32')
        foreach ($algorithm in @('mlkem','mldsa','slh_dsa','aead','cbc','hmac','kdf','rand','rsa','ec','ed25519','x25519','pkcs8','sha3','shake','libctx')) {
            Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
                '-fuse-ld=lld','-Icompat/include','-Iinclude',"tests/evp_$algorithm.c",
                "$directory/bhashopenssl-compat.lib",'-o',"$directory/evp-$algorithm.exe",
                '-Xlinker',"/libpath:$SdkLib",'-lkernel32','-lbcrypt','-lws2_32','-ladvapi32','-lcrypt32','-lshell32')
        }
        foreach ($test in @('smoke','windows_smoke_start','windows_peer','windows_reference')) {
            Invoke-Native $clang @('--target=x86_64-pc-windows-msvc','-std=c17','-O2',
                '-ffreestanding','-fno-builtin','-fno-stack-protector','-Iinclude',
                '-c',"tests/$test.c",'-o',"$directory/$test.obj")
        }
        Invoke-Native $linker ($link + @('/entry:bhash_windows_smoke_start',"/out:$directory/smoke.exe",
            "$directory/smoke.obj","$directory/windows_smoke_start.obj","$directory/bhashopenssl.lib") + $libraries)
        Invoke-Native $linker ($link + @('/entry:bhash_windows_peer_start',"/out:$directory/peer.exe",
            "$directory/windows_peer.obj","$directory/bhashopenssl.lib") + $libraries)
        Invoke-Native $linker ($link + @('/entry:bhash_windows_reference_start',"/out:$directory/reference.exe",
            "$directory/windows_reference.obj","$directory/bhashopenssl.lib") + $libraries)
    }
} finally {
    Pop-Location
}
