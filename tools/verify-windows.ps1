param(
    [string] $CompilerJar = $env:BHASH_COMPILER_JAR,
    [string] $OpenSsl = $env:OPENSSL_CLI,
    [string] $LlvmBin = $env:BHASH_LLVM_BIN,
    [string] $SdkLib = $env:BHASH_WINDOWS_SDK_UM_LIB
)
$ErrorActionPreference = 'Stop'
if (!$OpenSsl) { $OpenSsl = (Get-Command openssl.exe -ErrorAction Stop).Source }
$OpenSsl = (Resolve-Path -LiteralPath $OpenSsl).Path
if (!$LlvmBin) {
    $clangCommand = Get-Command clang.exe -ErrorAction SilentlyContinue
    if ($clangCommand) { $LlvmBin = Split-Path $clangCommand.Source }
    else { $LlvmBin = Join-Path $env:ProgramFiles 'LLVM/bin' }
}
function Invoke-Checked([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with status $LASTEXITCODE." }
}
function Assert-Condition([bool] $Condition, [string] $Message) {
    if (!$Condition) { throw $Message }
}
function Wait-Success([Diagnostics.Process] $Process) {
    if (!$Process.WaitForExit(17000)) { throw "Process $($Process.Id) timed out." }
    if ($Process.ExitCode -ne 0) { throw "Process $($Process.Id) exited with status $($Process.ExitCode)." }
}
function Wait-OpenSslListener([Diagnostics.Process] $Process, [int] $Port) {
    for ($i = 0; $i -lt 60 -and !$Process.HasExited; $i++) {
        $probe = [Net.Sockets.TcpClient]::new()
        try { $probe.Connect([Net.IPAddress]::Loopback,$Port); return }
        catch [Net.Sockets.SocketException] { Start-Sleep -Milliseconds 25 }
        finally { $probe.Dispose() }
    }
    throw 'The OpenSSL server did not start listening.'
}
function Start-BhashListener([string] $Peer, [string] $Stage, [string] $PortPath, [string] $Authentication, [string[]] $ExtraArguments) {
    $arguments = @('server')
    if ($Authentication) { $arguments += $Authentication }
    if ($ExtraArguments) { $arguments += $ExtraArguments }
    $launch = @{
        FilePath = $Peer; WorkingDirectory = $Stage; WindowStyle = 'Hidden'; PassThru = $true
        ArgumentList = $arguments; RedirectStandardOutput = $PortPath
    }
    if ($Peer -like "*quic-compat*") { $launch.RedirectStandardError = "$PortPath.err" }
    $process = Start-Process @launch
    $port = 0
    for ($i = 0; $i -lt 100 -and !$port -and !$process.HasExited; $i++) {
        if (Test-Path -LiteralPath $PortPath) {
            [void][int]::TryParse((Get-Content -LiteralPath $PortPath -Raw),[ref]$port)
        }
        if (!$port) { Start-Sleep -Milliseconds 25 }
    }
    if ($port -le 0) {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        throw 'The Bhash server did not start listening.'
    }
    @{ Process = $process; Port = $port }
}

$version = Invoke-Checked $OpenSsl @('version')
Assert-Condition ($version -like 'OpenSSL 3.5.*') 'Set OPENSSL_CLI to an OpenSSL 3.5 executable.'
$sslDll = Get-ChildItem -LiteralPath (Split-Path $OpenSsl) -Filter 'libssl-3*.dll' |
    Where-Object {
        Test-Path -LiteralPath (Join-Path $_.DirectoryName ($_.Name -replace '^libssl','libcrypto'))
    } | Select-Object -First 1
Assert-Condition ($null -ne $sslDll) 'Place the OpenSSL 3.5 SSL and crypto DLLs beside openssl.exe.'
$cryptoDll = Join-Path $sslDll.DirectoryName ($sslDll.Name -replace '^libssl','libcrypto')
& (Join-Path $PSScriptRoot 'build-windows.ps1') -CompilerJar $CompilerJar -LlvmBin $LlvmBin -SdkLib $SdkLib -TestDrivers

$output = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../build/windows')).Path
$pki = Join-Path $output 'bhash-openssl.exe'
$peer = Join-Path $output 'peer.exe'
$smoke = Join-Path $output 'smoke.exe'
$reference = Join-Path $output 'reference.exe'
$quic = Join-Path $output 'quic.exe'
$quicCompat = Join-Path $output 'quic-compat.exe'
$quicCompatReference = Join-Path $output 'quic-compat-reference.exe'
$quicReference = Join-Path $output 'quic-reference.exe'
$quicTlsReference = Join-Path $output 'quic-tls-reference.exe'
Copy-Item -LiteralPath $sslDll.FullName,$cryptoDll -Destination $output -Force
# Link the independent reference listener to the same OpenSSL DLL as the CLI.
$sslImports = @('SSL_set_quic_tls_early_data_enabled','SSL_set_quic_tls_cbs','SSL_set_quic_tls_transport_params','SSL_set_accept_state',
    'SSL_set_connect_state','SSL_set_shutdown','OSSL_QUIC_server_method','SSL_CTX_new','SSL_CTX_free','SSL_CTX_set_alpn_select_cb','SSL_CTX_set_msg_callback',
    'SSL_CTX_use_certificate_chain_file','SSL_CTX_use_PrivateKey_file','SSL_CTX_set_ciphersuites','SSL_CTX_ctrl',
    'SSL_new_listener','SSL_set_fd','SSL_listen','SSL_accept_connection','SSL_read','SSL_write',
    'SSL_stream_conclude','SSL_shutdown','SSL_get_shutdown','SSL_free','TLS_server_method','TLS_client_method',
    'SSL_CTX_load_verify_locations','SSL_CTX_set_verify','SSL_set1_host','SSL_new','SSL_accept','SSL_connect',
    'SSL_version','SSL_get_error','SSL_do_handshake','SSL_key_update','SSL_get_key_update_type',
    'SSL_export_keying_material','SSL_export_keying_material_early','SSL_CTX_set_max_early_data',
    'SSL_get1_session','SSL_SESSION_is_resumable','SSL_set_session','SSL_SESSION_free','SSL_session_reused',
    'SSL_read_early_data','SSL_write_early_data','SSL_get_early_data_status','SSL_set_post_handshake_auth',
    'SSL_verify_client_post_handshake','SSL_get0_peer_certificate','SSL_get_verify_result',
    'SSL_get_peer_cert_chain','SSL_get0_verified_chain','SSL_SESSION_get_id','SSL_get_session',
    'SSL_CTX_sess_set_new_cb','SSL_CTX_sess_get_new_cb','SSL_CTX_sess_set_get_cb','SSL_CTX_sess_get_get_cb',
    'SSL_CTX_sess_set_remove_cb','SSL_CTX_sess_get_remove_cb','SSL_CTX_add_session','SSL_CTX_remove_session',
    'SSL_SESSION_get_max_early_data','SSL_get_event_timeout','SSL_handle_events',
    'OSSL_QUIC_client_method','SSL_set_blocking_mode','SSL_set1_initial_peer_addr','SSL_ctrl',
    'SSL_get_current_cipher','SSL_CIPHER_get_name',
    'SSL_CTX_set_alpn_protos','SSL_get0_alpn_selected','SSL_get0_group_name','SSL_is_connection',
    'SSL_is_listener','SSL_get0_listener','SSL_get0_connection','SSL_is_init_finished','SSL_pending',
    'SSL_set_default_stream_mode','SSL_set_incoming_stream_policy','SSL_new_stream','SSL_accept_stream',
    'SSL_get_accept_stream_queue_len','SSL_get_accept_connection_queue_len','SSL_get_stream_type',
    'SSL_get_stream_id','SSL_is_stream_local','SSL_stream_reset','SSL_get_stream_write_state',
    'SSL_get_stream_read_state','SSL_get_stream_read_error_code','SSL_get_stream_write_error_code')
$definition = Join-Path $output 'ssl-reference.def'
@("LIBRARY $($sslDll.Name)",'EXPORTS') + $sslImports | Set-Content -Encoding ascii $definition
$importLibrary = Join-Path $output 'ssl-reference.lib'
Invoke-Checked (Join-Path $LlvmBin 'lld-link.exe') @('/lib','/machine:x64',"/def:$definition","/out:$importLibrary")
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') @('--target=x86_64-pc-windows-msvc','-std=c17','-O2',
    '-Wall','-Wextra','-Werror','-fuse-ld=lld',(Join-Path $PSScriptRoot '../tests/quic_reference.c'),
    $importLibrary,'-lws2_32','-o',$quicReference)

$controls = Join-Path $output 'tls13-controls.exe'
$controlsReference = Join-Path $output 'tls13-controls-reference.exe'
$controlSources = @((Join-Path $PSScriptRoot '../tests/tls13_controls.c'),
    (Join-Path $PSScriptRoot '../tests/openssl_compat_tcp.c'))
$controlFlags = @('--target=x86_64-pc-windows-msvc','-std=c17','-O2','-Wall','-Wextra','-Werror',
    '-fuse-ld=lld',('-I' + (Join-Path $PSScriptRoot '../compat/include')),('-I' + (Join-Path $PSScriptRoot '../include')))
$controlLibs = @('-lws2_32','-lbcrypt','-ladvapi32','-lcrypt32','-lshell32')
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + $controlSources +
    @((Join-Path $output 'bhashopenssl-compat.lib'),'-o',$controls) + $controlLibs)
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + $controlSources +
    @('-DBHASH_REFERENCE',(Join-Path $output 'bhashopenssl.lib'),$importLibrary,'-o',$controlsReference) + $controlLibs)

# Use the OpenSSL CLI's libcrypto for the independent EVP peers.
$kem = Join-Path $output 'evp-mlkem.exe'
$kemReference = Join-Path $output 'evp-mlkem-reference.exe'
$dsa = Join-Path $output 'evp-mldsa.exe'
$dsaReference = Join-Path $output 'evp-mldsa-reference.exe'
$slh = Join-Path $output 'evp-slh_dsa.exe'
$slhReference = Join-Path $output 'evp-slh_dsa-reference.exe'
$xEvp = Join-Path $output 'evp-x25519.exe'
$xReference = Join-Path $output 'evp-x25519-reference.exe'
$shakeEvp = Join-Path $output 'evp-shake.exe'
$shakeReference = Join-Path $output 'evp-shake-reference.exe'
$libctxEvp = Join-Path $output 'evp-libctx.exe'
$libctxReference = Join-Path $output 'evp-libctx-reference.exe'
$sha3Evp = Join-Path $output 'evp-sha3.exe'
$sha3Reference = Join-Path $output 'evp-sha3-reference.exe'
$pkcs8Evp = Join-Path $output 'evp-pkcs8.exe'
$pkcs8Reference = Join-Path $output 'evp-pkcs8-reference.exe'
$edEvp = Join-Path $output 'evp-ed25519.exe'
$edReference = Join-Path $output 'evp-ed25519-reference.exe'
$ecEvp = Join-Path $output 'evp-ec.exe'
$ecReference = Join-Path $output 'evp-ec-reference.exe'
$rsaEvp = Join-Path $output 'evp-rsa.exe'
$rsaReference = Join-Path $output 'evp-rsa-reference.exe'
$rand = Join-Path $output 'evp-rand.exe'
$randReference = Join-Path $output 'evp-rand-reference.exe'
$randFailure = Join-Path $output 'rand-failure.exe'
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + @(
    (Join-Path $PSScriptRoot '../tests/rand_failure.c'), (Join-Path $output 'bhashopenssl-compat.lib'),
    '-o', $randFailure) + $controlLibs)
$kdf = Join-Path $output 'evp-kdf.exe'
$kdfReference = Join-Path $output 'evp-kdf-reference.exe'
$hmac = Join-Path $output 'evp-hmac.exe'
$hmacReference = Join-Path $output 'evp-hmac-reference.exe'
$cbc = Join-Path $output 'evp-cbc.exe'
$cbcReference = Join-Path $output 'evp-cbc-reference.exe'
$gcm = Join-Path $output 'evp-aead.exe'
$gcmReference = Join-Path $output 'evp-aead-reference.exe'
$evpImports = @('HMAC','EVP_sha256','EVP_aes_128_ecb','EVP_aes_128_gcm','EVP_CIPHER_CTX_new',
    'EVP_CIPHER_CTX_free','EVP_CipherInit_ex','EVP_CipherUpdate','EVP_CipherFinal_ex','EVP_CIPHER_CTX_ctrl',
    'EVP_PKEY_new_raw_private_key','EVP_PKEY_new_raw_private_key_ex','EVP_PKEY_get_raw_private_key',
    'EVP_PKEY_new_raw_public_key','EVP_PKEY_new_raw_public_key_ex','EVP_PKEY_get_raw_public_key',
    'EVP_PKEY_CTX_set_ec_paramgen_curve_nid','EVP_PKEY_get_group_name','EVP_PKEY_derive_init',
    'EVP_PKEY_derive_init_ex','EVP_PKEY_derive_set_peer_ex','EVP_PKEY_derive_set_peer','EVP_PKEY_derive',
    'EVP_PKEY_CTX_set_rsa_keygen_bits','EVP_PKEY_CTX_set_rsa_padding','EVP_PKEY_CTX_set_rsa_pss_saltlen',
    'EVP_PKEY_CTX_set_rsa_mgf1_md','EVP_PKEY_CTX_set_signature_md','EVP_PKEY_get_bits',
    'EVP_PKEY_sign_init','EVP_PKEY_verify_init','EVP_DigestSignUpdate','EVP_DigestVerifyUpdate',
    'EVP_DigestSignFinal','EVP_DigestVerifyFinal','EVP_DigestSignInit_ex','EVP_sha384','EVP_sha512',
    'EVP_shake128','EVP_shake256','EVP_MD_xof','EVP_MD_get_flags','EVP_MD_get_params',
    'EVP_MD_gettable_ctx_params','EVP_MD_settable_ctx_params','EVP_MD_CTX_get_params','EVP_MD_CTX_set_params',
    'EVP_MD_CTX_reset','EVP_MD_CTX_ctrl','EVP_DigestFinalXOF','EVP_DigestSqueeze',
    'EVP_sha3_224','EVP_sha3_256','EVP_sha3_384','EVP_sha3_512','EVP_get_digestbyname','EVP_Q_digest',
    'OSSL_LIB_CTX_new','OSSL_LIB_CTX_free','EVP_MD_CTX_get1_md',
    'OSSL_PROVIDER_load','OSSL_PROVIDER_unload','OSSL_PROVIDER_available','OSSL_PROVIDER_get0_name',
    'EVP_MD_get0_provider','EVP_CIPHER_get0_provider','EVP_MAC_get0_provider','EVP_KDF_get0_provider',
    'EVP_SIGNATURE_get0_provider','EVP_PKEY_get0_provider',
    'EVP_set_default_properties','EVP_get1_default_properties','EVP_default_properties_enable_fips',
    'EVP_default_properties_is_fips_enabled','EVP_PKEY_CTX_get0_propq','CRYPTO_free',
    'EVP_MD_fetch','EVP_MD_free','EVP_MD_up_ref','EVP_MD_is_a','EVP_MD_get0_name','EVP_MD_get_type',
    'EVP_MD_get_size','EVP_MD_get_block_size','EVP_MD_CTX_get_size_ex','EVP_MD_CTX_get0_md','EVP_MD_CTX_dup',
    'EVP_DigestInit_ex','EVP_DigestInit_ex2','EVP_DigestUpdate','EVP_DigestFinal_ex','EVP_DigestFinal',
    'OSSL_PARAM_construct_uint','EVP_Digest','i2d_PrivateKey','i2d_PUBKEY','d2i_AutoPrivateKey','d2i_PUBKEY',
    'RAND_bytes','RAND_priv_bytes','ERR_peek_error','ERR_get_error','ERR_error_string',
    'EVP_CIPHER_fetch','EVP_CIPHER_free','EVP_CIPHER_up_ref','EVP_CIPHER_is_a','EVP_CIPHER_get0_name',
    'EVP_CIPHER_CTX_get0_cipher','EVP_KDF_up_ref','EVP_MAC_up_ref',
    'EVP_KDF_fetch','EVP_KDF_is_a','EVP_KDF_get0_name','EVP_KDF_free','EVP_KDF_CTX_new','EVP_KDF_CTX_free',
    'EVP_KDF_CTX_kdf','EVP_KDF_CTX_dup','EVP_KDF_CTX_reset','EVP_KDF_CTX_get_params','EVP_KDF_CTX_set_params',
    'EVP_KDF_CTX_get_kdf_size','EVP_KDF_derive','OSSL_PARAM_construct_uint64',
    'EVP_MAC_fetch','EVP_MAC_is_a','EVP_MAC_get0_name','EVP_MAC_free','EVP_MAC_CTX_new','EVP_MAC_CTX_free',
    'EVP_MAC_CTX_get0_mac','EVP_MAC_CTX_dup','EVP_MAC_CTX_get_params','EVP_MAC_CTX_set_params',
    'EVP_MAC_CTX_get_mac_size','EVP_MAC_CTX_get_block_size','EVP_MAC_init','EVP_MAC_update','EVP_MAC_final',
    'EVP_Q_mac','OSSL_PARAM_construct_utf8_string','OSSL_PARAM_construct_size_t',
    'EVP_aes_128_cbc','EVP_aes_192_cbc','EVP_aes_256_cbc','EVP_CIPHER_CTX_set_padding','EVP_CipherInit_ex2',
    'EVP_aes_192_gcm','EVP_aes_256_gcm','EVP_chacha20_poly1305','EVP_EncryptInit_ex2','EVP_CIPHER_get_key_length','EVP_CIPHER_get_iv_length','EVP_CIPHER_get_block_size','EVP_CIPHER_get_mode',
    'EVP_CIPHER_CTX_copy','EVP_CIPHER_CTX_reset','EVP_CIPHER_CTX_get_key_length','EVP_CIPHER_CTX_get_iv_length',
    'EVP_CIPHER_CTX_get_block_size','EVP_CIPHER_CTX_is_encrypting','EVP_CIPHER_CTX_set_params','EVP_CIPHER_CTX_get_params',
    'EVP_EncryptInit_ex','EVP_EncryptUpdate','EVP_EncryptFinal_ex','EVP_DecryptInit_ex','EVP_DecryptInit_ex2',
    'EVP_DecryptUpdate','EVP_DecryptFinal_ex','ERR_clear_error',
    'EVP_PKEY_CTX_new_from_name','EVP_PKEY_CTX_new_from_pkey','EVP_PKEY_CTX_free','EVP_PKEY_CTX_get0_libctx',
    'EVP_PKEY_CTX_set_params','EVP_PKEY_fromdata_init','EVP_PKEY_fromdata','EVP_PKEY_keygen_init',
    'EVP_PKEY_generate','EVP_PKEY_Q_keygen','EVP_PKEY_is_a','EVP_PKEY_get_size',
    'EVP_PKEY_get_octet_string_param','EVP_PKEY_encapsulate_init','EVP_PKEY_encapsulate',
    'EVP_PKEY_decapsulate_init','EVP_PKEY_decapsulate','EVP_PKEY_free',
    'OSSL_PARAM_construct_octet_string','OSSL_PARAM_construct_end','EVP_SIGNATURE_fetch','EVP_SIGNATURE_free',
    'EVP_SIGNATURE_up_ref','EVP_SIGNATURE_get0_name','EVP_SIGNATURE_is_a',
    'EVP_PKEY_sign_message_init','EVP_PKEY_verify_message_init','EVP_PKEY_sign','EVP_PKEY_verify',
    'OSSL_PARAM_construct_int','EVP_MD_CTX_new','EVP_MD_CTX_free','EVP_DigestSignInit','EVP_DigestSign',
    'EVP_DigestVerifyInit','EVP_DigestVerifyInit_ex','EVP_DigestVerify',
    'BIO_ADDR_new','BIO_ADDR_free','BIO_ADDR_dup','BIO_ADDR_copy','BIO_ADDR_clear','BIO_ADDR_rawmake',
    'BIO_ADDR_family','BIO_ADDR_rawaddress','BIO_ADDR_rawport','BIO_new_bio_dgram_pair',
    'BIO_new','BIO_s_mem','BIO_new_file','BIO_new_mem_buf','PEM_read_bio_PUBKEY','PEM_write_bio_PUBKEY',
    'PEM_read_bio_PUBKEY_ex','PEM_write_bio_PUBKEY_ex','PEM_read_bio_PrivateKey','PEM_read_bio_PrivateKey_ex',
    'PEM_write_bio_PrivateKey','PEM_write_bio_PrivateKey_ex','PEM_write_bio_PKCS8PrivateKey','i2d_PKCS8PrivateKey_bio','d2i_PKCS8PrivateKey_bio',
    'EVP_PKEY_get_id','BIO_read','BIO_write','BIO_ctrl_pending','BIO_test_flags','BIO_free')
$evpDefinition = Join-Path $output 'evp-reference.def'
@("LIBRARY $([IO.Path]::GetFileName($cryptoDll))",'EXPORTS') + $evpImports | Set-Content -Encoding ascii $evpDefinition
$evpLibrary = Join-Path $output 'evp-reference.lib'
Invoke-Checked (Join-Path $LlvmBin 'lld-link.exe') @('/lib','/machine:x64',"/def:$evpDefinition","/out:$evpLibrary")
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + @(
    (Join-Path $PSScriptRoot '../tests/quic_tls_reference.c'),(Join-Path $output 'quic_tls.obj'),
    $importLibrary,$evpLibrary,'-o',$quicTlsReference) + $controlLibs)
$quicSource = Join-Path $PSScriptRoot '../tests/quic_compat.c'
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + @($quicSource,
    (Join-Path $output 'bhashopenssl-compat.lib'),'-o',$quicCompat) + $controlLibs)
Invoke-Checked (Join-Path $LlvmBin 'clang.exe') ($controlFlags + @('-DBHASH_REFERENCE',$quicSource,
    $importLibrary,$evpLibrary,'-o',$quicCompatReference) + $controlLibs)
foreach ($algorithm in @('mlkem','mldsa','slh_dsa','aead','cbc','hmac','kdf','rand','rsa','ec','ed25519','x25519','pkcs8','sha3','shake','libctx')) {
    Invoke-Checked (Join-Path $LlvmBin 'clang.exe') @('--target=x86_64-pc-windows-msvc','-std=c17','-O2',
        '-Wall','-Wextra','-Werror','-fuse-ld=lld','-DBHASH_REFERENCE',('-I' + (Join-Path $PSScriptRoot '../compat/include')),
        (Join-Path $PSScriptRoot "../tests/evp_$algorithm.c"),$evpLibrary,'-o',(Join-Path $output "evp-$algorithm-reference.exe"))
}
$referenceServer = $null
$ocspServer = $null
$nativeClient = $null
$nativeServer = $null
$oldOpenSslConfig = $env:OPENSSL_CONF
$oldCaFile = $env:SSL_CERT_FILE
$oldCaDir = $env:SSL_CERT_DIR
$stage = Join-Path $output ('verification ' + [char]0x03A9 + ' ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
Push-Location $stage
try {
    $env:OPENSSL_CONF = 'NUL'
    Invoke-Checked $smoke @()
    Invoke-Checked $kem @('generate','bhash')
    Invoke-Checked $kemReference @('generate','openssl')
    Invoke-Checked $kem @('exchange','bhash','openssl')
    Invoke-Checked $kemReference @('exchange','openssl','bhash')
    Invoke-Checked $kem @('verify','bhash','openssl')
    Invoke-Checked $kemReference @('verify','openssl','bhash')
    Invoke-Checked $dsa @('generate','bhash')
    Invoke-Checked $dsaReference @('generate','openssl')
    Invoke-Checked $dsa @('verify','openssl')
    Invoke-Checked $dsaReference @('verify','bhash')
    Invoke-Checked $shakeEvp @('generate','bhash.shake')
    Invoke-Checked $shakeReference @('generate','openssl.shake')
    Invoke-Checked $shakeEvp @('verify','openssl.shake')
    Invoke-Checked $shakeReference @('verify','bhash.shake')
    Invoke-Checked $libctxEvp @('generate','bhash.libctx')
    Invoke-Checked $libctxReference @('generate','openssl.libctx')
    Invoke-Checked $libctxEvp @('verify','openssl.libctx')
    Invoke-Checked $libctxReference @('verify','bhash.libctx')
    Invoke-Checked $sha3Evp @('generate','bhash.sha3')
    Invoke-Checked $sha3Reference @('generate','openssl.sha3')
    Invoke-Checked $sha3Evp @('verify','openssl.sha3')
    Invoke-Checked $sha3Reference @('verify','bhash.sha3')
    Invoke-Checked $pkcs8Evp @('generate','bhash')
    Invoke-Checked $pkcs8Reference @('generate','openssl')
    foreach ($digest in 'SHA1','SHA384','SHA512') {
        Invoke-Checked $OpenSsl @('pkcs8','-topk8','-in','openssl-ED25519-private.pem','-passin','pass:interop-pass',
            '-v2','aes-256-cbc','-v2prf',"hmacWith$digest",'-iter','2048','-passout','pass:interop-pass',
            '-out',"openssl-ED25519-$digest")
    }
    Invoke-Checked $pkcs8Evp @('verify','openssl')
    Invoke-Checked $pkcs8Reference @('verify','bhash')
    Invoke-Checked $edEvp @('generate','bhash')
    Invoke-Checked $edReference @('generate','openssl')
    Invoke-Checked $edEvp @('verify','openssl')
    Invoke-Checked $edReference @('verify','bhash')
    foreach ($action in 'generate','derive','verify') {
        Invoke-Checked $xEvp @($action,'bhash')
        Invoke-Checked $xReference @($action,'openssl')
        Invoke-Checked $ecEvp @($action,'bhash')
        Invoke-Checked $ecReference @($action,'openssl')
    }
    Invoke-Checked $rsaEvp @('generate','bhash')
    Invoke-Checked $rsaReference @('generate','openssl')
    Invoke-Checked $rsaEvp @('verify','openssl')
    Invoke-Checked $rsaReference @('verify','bhash')
    Invoke-Checked $randFailure @()
    Invoke-Checked $rand @('generate','bhash.rand')
    Invoke-Checked $randReference @('generate','openssl.rand')
    Invoke-Checked $rand @('verify','openssl.rand')
    Invoke-Checked $randReference @('verify','bhash.rand')
    Invoke-Checked $kdf @('bhash.kdf')
    Invoke-Checked $kdfReference @('openssl.kdf')
    Assert-Condition ((Get-FileHash bhash.kdf).Hash -eq (Get-FileHash openssl.kdf).Hash) 'EVP_KDF output differs.'
    Invoke-Checked $hmac @('bhash.hmac')
    Invoke-Checked $hmacReference @('openssl.hmac')
    Assert-Condition ((Get-FileHash bhash.hmac).Hash -eq (Get-FileHash openssl.hmac).Hash) 'EVP_MAC HMAC output differs.'
    Invoke-Checked $cbc @('encrypt','bhash.cbc')
    Invoke-Checked $cbcReference @('encrypt','openssl.cbc')
    Assert-Condition ((Get-FileHash bhash.cbc).Hash -eq (Get-FileHash openssl.cbc).Hash) 'AES-CBC output differs.'
    Invoke-Checked $cbc @('decrypt','openssl.cbc')
    Invoke-Checked $cbcReference @('decrypt','bhash.cbc')
    Invoke-Checked $gcm @('encrypt','bhash.gcm')
    Invoke-Checked $gcmReference @('encrypt','openssl.gcm')
    Assert-Condition ((Get-FileHash bhash.gcm).Hash -eq (Get-FileHash openssl.gcm).Hash) 'AES-GCM output differs.'
    Invoke-Checked $gcm @('decrypt','openssl.gcm')
    Invoke-Checked $gcmReference @('decrypt','bhash.gcm')
    Invoke-Checked $gcm @('encrypt','bhash.chacha','chacha')
    Invoke-Checked $gcmReference @('encrypt','openssl.chacha','chacha')
    Assert-Condition ((Get-FileHash bhash.chacha).Hash -eq (Get-FileHash openssl.chacha).Hash) 'ChaCha20-Poly1305 output differs.'
    Invoke-Checked $gcm @('decrypt','openssl.chacha','chacha')
    Invoke-Checked $gcmReference @('decrypt','bhash.chacha','chacha')
    Invoke-Checked $slh @('generate','bhash')
    Invoke-Checked $slhReference @('generate','openssl')
    Invoke-Checked $slh @('verify','openssl','bhash')
    Invoke-Checked $slhReference @('verify','bhash','openssl')
    $readobj = Join-Path $LlvmBin 'llvm-readobj.exe'
    $systemDlls = @('bcrypt.dll','kernel32.dll','ws2_32.dll','advapi32.dll','crypt32.dll','shell32.dll')
    foreach ($exe in @($pki,$smoke,$peer,$reference)) {
        $inspection = Invoke-Checked $readobj @('--file-headers','--coff-imports',$exe)
        Assert-Condition (($inspection -join ' ') -match 'IMAGE_FILE_MACHINE_AMD64') "Unexpected machine type in $exe"
        $dlls = @($inspection | ForEach-Object {
            if ($_ -match '^\s+Name:\s+(\S+\.dll)\s*$') { $Matches[1] }
        })
        Assert-Condition ($dlls.Count -gt 0) "Missing dependency inspection for $exe"
        foreach ($dll in $dlls) {
            Assert-Condition ($systemDlls -contains $dll) "Unexpected dependency $dll in $exe"
        }
    }
    $nm = Join-Path $LlvmBin 'llvm-nm.exe'
    $undefined = Invoke-Checked $nm @('--undefined-only','--format=posix',(Join-Path $output 'bhashopenssl.lib'))
    foreach ($line in $undefined) {
        if ($line -match '^(\S+)\s+U(\s|$)') {
            Assert-Condition ($Matches[1].StartsWith('__imp_')) "Unexpected library import $($Matches[1])"
        }
    }
    'Windows x86-64 smoke and system-only PE imports passed'

    Invoke-Checked $pki @('rand','-out','random-raw','1M')
    Assert-Condition ((Get-Item random-raw).Length -eq 1048576) 'rand returned the wrong byte count.'
    Assert-Condition ((Get-Acl random-raw).AreAccessRulesProtected) 'rand inherited its directory ACL.'
    foreach ($count in 1,2,3,47,48,49,24575,24576,24577,65537) {
        $encoded = "random-$count.b64"
        Invoke-Checked $pki @('rand','-base64','-out',$encoded,"$count")
        Invoke-Checked $OpenSsl @('base64','-d','-in',$encoded,'-out','random-decoded')
        Assert-Condition ((Get-Item random-decoded).Length -eq $count) "rand Base64 length mismatch for $count."
        Invoke-Checked $OpenSsl @('base64','-in','random-decoded','-out','random-encoded')
        $actual = [IO.File]::ReadAllText((Join-Path $stage $encoded))
        $expected = [IO.File]::ReadAllText((Join-Path $stage 'random-encoded'))
        Assert-Condition ($actual -ceq $expected) "rand Base64 format mismatch for $count. Lengths $($actual.Length) and $($expected.Length)."
    }
    Invoke-Checked $OpenSsl @('rand','-base64','-out','reference-b64','49')
    $reference64 = [IO.File]::ReadAllText((Join-Path $stage 'reference-b64'))
    $native64 = [IO.File]::ReadAllText((Join-Path $stage 'random-49.b64'))
    Assert-Condition (($native64 -creplace '[A-Za-z0-9+/]','X') -ceq ($reference64 -creplace '[A-Za-z0-9+/]','X')) "rand Base64 line endings differ from OpenSSL. Lengths $($native64.Length) and $($reference64.Length)."
    Invoke-Checked $pki @('rand','-hex','-out','random-hex','25K')
    $hex = [IO.File]::ReadAllText((Join-Path $stage 'random-hex'))
    Invoke-Checked $OpenSsl @('rand','-hex','-out','reference-hex','25K')
    $referenceHex = [IO.File]::ReadAllText((Join-Path $stage 'reference-hex'))
    Assert-Condition ($hex -cmatch '^[0-9a-f]{51200}\r?\n\z' -and $hex.Length -eq $referenceHex.Length) "rand hex length or wrapping differs from OpenSSL. Lengths $($hex.Length) and $($referenceHex.Length)."
    $key = Invoke-Checked $pki @('rand','-hex','32')
    Assert-Condition ($key -cmatch '^[0-9a-f]{64}$') 'rand returned an invalid hex key.'
    $cipher = @('-aes-256-ctr','-K',$key,'-iv',('0' * 32))
    Invoke-Checked $OpenSsl (@('enc') + $cipher + @('-in','random-raw','-out','random-encrypted'))
    Invoke-Checked $OpenSsl (@('enc','-d') + $cipher + @('-in','random-encrypted','-out','random-decrypted'))
    Assert-Condition ((Get-FileHash random-raw).Hash -eq (Get-FileHash random-decrypted).Hash) 'OpenSSL rand key round trip failed.'
    & $pki rand -out random-raw 8
    Assert-Condition ($LASTEXITCODE -ne 0 -and (Get-FileHash random-raw).Hash -eq (Get-FileHash random-decrypted).Hash) 'rand overwrote existing output.'
    foreach ($count in '0','-1','1k','1KB','1.5M','K','2305843009213693952','2097152T','18446744073709551616') {
        & $pki rand -out invalid-rand $count
        Assert-Condition ($LASTEXITCODE -ne 0) "rand accepted invalid size $count."
    }
    & $pki rand -hex -base64 -out invalid-rand 32
    Assert-Condition ($LASTEXITCODE -ne 0 -and !(Test-Path invalid-rand)) 'rand published output after an invalid request.'
    'Windows rand passed OpenSSL Base64 and hex key interoperability, size and output protection checks'

    $enc = @('-aes-256-cbc','-salt','-pass','file:enc.pass')
    [IO.File]::WriteAllText((Join-Path $stage 'enc.pass'), ('a' * 90) + "`r`n")
    Invoke-Checked $OpenSsl @('rand','-out','plaintext','16400')
    Invoke-Checked $pki (@('enc') + $enc + @('-in','plaintext','-out','bhash.enc'))
    Invoke-Checked $OpenSsl (@('enc','-d','-pbkdf2') + $enc + @('-in','bhash.enc','-out','openssl.dec'))
    $plainHash = (Get-FileHash -LiteralPath plaintext).Hash
    Assert-Condition ((Get-FileHash -LiteralPath openssl.dec).Hash -eq $plainHash) 'OpenSSL decrypted different bytes.'
    Invoke-Checked $OpenSsl (@('enc','-iter','12345') + $enc + @('-in','plaintext','-out','openssl.enc'))
    Invoke-Checked $pki (@('enc','-d','-iter','12345') + $enc + @('-in','openssl.enc','-out','bhash.dec'))
    Assert-Condition ((Get-FileHash -LiteralPath bhash.dec).Hash -eq $plainHash) 'Bhash decrypted different bytes.'
    [IO.File]::WriteAllBytes((Join-Path $stage 'empty'), [byte[]]@())
    Invoke-Checked $pki (@('enc','-pbkdf2') + $enc + @('-in','empty','-out','empty.enc'))
    Invoke-Checked $pki (@('enc','-d') + $enc + @('-in','empty.enc','-out','empty.dec'))
    Assert-Condition ((Get-Item -LiteralPath empty.dec).Length -eq 0) 'Extra bytes in the decrypted empty file.'
    $ciphertext = [IO.File]::ReadAllBytes((Join-Path $stage 'bhash.enc'))
    [Array]::Resize([ref]$ciphertext, $ciphertext.Length - 1)
    [IO.File]::WriteAllBytes((Join-Path $stage 'truncated.enc'), $ciphertext)
    & $pki enc -d @enc -in truncated.enc -out bhash.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted truncated ciphertext.'
    Assert-Condition ((Get-FileHash -LiteralPath bhash.dec).Hash -eq $plainHash) 'Failed decryption changed the output.'
    'Windows AES-256-CBC enc interoperated with OpenSSL'

    $gcm = @('-aes-256-gcm','-pass','file:enc.pass')
    Invoke-Checked $OpenSsl @('rand','-out','gcm.plain','16385')
    Invoke-Checked $pki (@('enc') + $gcm + @('-iter','12345','-in','gcm.plain','-out','gcm.enc'))
    Invoke-Checked $pki (@('enc','-d') + $gcm + @('-in','gcm.enc','-out','gcm.dec'))
    $gcmHash = (Get-FileHash -LiteralPath gcm.plain).Hash
    Assert-Condition ((Get-FileHash -LiteralPath gcm.dec).Hash -eq $gcmHash) 'GCM decrypted different bytes.'
    Invoke-Checked $pki (@('enc') + $gcm + @('-in','empty','-out','gcm-empty.enc'))
    Invoke-Checked $pki (@('enc','-d') + $gcm + @('-in','gcm-empty.enc','-out','gcm-empty.dec'))
    Assert-Condition ((Get-Item -LiteralPath gcm-empty.dec).Length -eq 0) 'GCM returned bytes for an empty file.'
    # Independent known answer generated with Node's OpenSSL-backed AES-GCM.
    $gcmFixture = Join-Path $PSScriptRoot '../tests/enc_gcm.b64'
    [IO.File]::WriteAllBytes((Join-Path $stage 'gcm-vector.enc'),
        [Convert]::FromBase64String([IO.File]::ReadAllText($gcmFixture)))
    [IO.File]::WriteAllText((Join-Path $stage 'gcm-vector.pass'), 'gcm-known-answer')
    Invoke-Checked $pki @('enc','-d','-aes-256-gcm','-pass','file:gcm-vector.pass',
        '-in','gcm-vector.enc','-out','gcm-vector.dec')
    Assert-Condition ([IO.File]::ReadAllText((Join-Path $stage 'gcm-vector.dec')) -ceq 'Bhash AES-GCM known answer') 'GCM known answer did not match.'
    $gcmCiphertext = [IO.File]::ReadAllBytes((Join-Path $stage 'gcm.enc'))
    foreach ($offset in @(11,12,28,40,($gcmCiphertext.Length - 1))) {
        $tampered = $gcmCiphertext.Clone()
        $tampered[$offset] = $tampered[$offset] -bxor 1
        [IO.File]::WriteAllBytes((Join-Path $stage 'gcm-bad.enc'), $tampered)
        & $pki enc -d @gcm -in gcm-bad.enc -out gcm.dec
        Assert-Condition ($LASTEXITCODE -ne 0) "Accepted GCM tampering at offset $offset."
        Assert-Condition ((Get-FileHash -LiteralPath gcm.dec).Hash -eq $gcmHash) 'Failed GCM decryption changed the output.'
    }
    [Array]::Resize([ref]$gcmCiphertext, $gcmCiphertext.Length - 1)
    [IO.File]::WriteAllBytes((Join-Path $stage 'gcm-bad.enc'), $gcmCiphertext)
    & $pki enc -d @gcm -in gcm-bad.enc -out gcm-absent.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted truncated GCM ciphertext.'
    & $pki enc -d -aes-256-gcm -pass file:gcm-vector.pass -in gcm.enc -out gcm-absent.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a wrong GCM password.'
    Assert-Condition (!(Test-Path -LiteralPath gcm-absent.dec)) 'Failed GCM decryption published output.'
    Assert-Condition (!(Get-ChildItem -Force -Filter '.bhash-enc-*')) 'GCM left a temporary output behind.'
    'Windows AES-256-GCM enc round trips, independent known answer, and tamper rejection passed'

    $kek = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    [IO.File]::WriteAllText((Join-Path $stage 'cms.key'), $kek)
    Invoke-Checked $OpenSsl @('rand','-out','cms.plain','65537')
    Invoke-Checked $pki @('cms','-encrypt','-binary','-aes-256-gcm','-secretkey','file:cms.key',
        '-secretkeyid','010203','-in','cms.plain','-outform','DER','-out','cms-bhash.der')
    Invoke-Checked $OpenSsl @('cms','-decrypt','-binary','-inform','DER','-secretkey',$kek,
        '-secretkeyid','010203','-in','cms-bhash.der','-out','cms-openssl.dec')
    $cmsHash = (Get-FileHash -LiteralPath cms.plain).Hash
    Assert-Condition ((Get-FileHash -LiteralPath cms-openssl.dec).Hash -eq $cmsHash) 'OpenSSL CMS plaintext differed.'
    Invoke-Checked $OpenSsl @('cms','-encrypt','-binary','-aes-256-gcm','-secretkey',$kek,
        '-secretkeyid','010203','-in','cms.plain','-outform','DER','-out','cms-openssl.der')
    Invoke-Checked $pki @('cms','-decrypt','-binary','-inform','DER','-secretkey',$kek,
        '-in','cms-openssl.der','-out','cms-bhash.dec')
    Assert-Condition ((Get-FileHash -LiteralPath cms-bhash.dec).Hash -eq $cmsHash) 'Bhash CMS plaintext differed.'
    Invoke-Checked $pki @('cms','-encrypt','-aes-256-gcm','-secretkey','file:cms.key','-secretkeyid',
        '01','-in','empty','-out','cms-empty.der')
    Invoke-Checked $OpenSsl @('cms','-decrypt','-binary','-inform','DER','-secretkey',$kek,
        '-in','cms-empty.der','-out','cms-empty.dec')
    Assert-Condition ((Get-Item -LiteralPath cms-empty.dec).Length -eq 0) 'CMS returned bytes for an empty file.'
    $cmsTampered = [IO.File]::ReadAllBytes((Join-Path $stage 'cms-openssl.der'))
    $cmsTampered[-1] = $cmsTampered[-1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-bad.der'), $cmsTampered)
    & $pki cms -decrypt -secretkey file:cms.key -in cms-bad.der -out cms-bhash.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a tampered CMS tag.'
    & $pki cms -decrypt -secretkey file:cms.key -secretkeyid 04 -in cms-openssl.der -out cms-bhash.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a mismatched CMS recipient identifier.'
    Assert-Condition ((Get-FileHash -LiteralPath cms-bhash.dec).Hash -eq $cmsHash) 'Failed CMS decryption changed the output.'
    $wrongKek = '0' * 64
    & $pki cms -decrypt -secretkey $wrongKek -in cms-openssl.der -out cms-absent.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a wrong CMS key.'
    Assert-Condition (!(Test-Path -LiteralPath cms-absent.dec)) 'Failed CMS decryption published output.'
    'Windows CMS AES-256-GCM interoperated with OpenSSL both ways and rejected tampering'

    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_pq.py'),$pki,$OpenSsl)
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_wide_keys.py'),$pki,$OpenSsl)
    foreach ($secret in 'ML-KEM-512-PEM-bhash-openssl.sent','ML-KEM-512-PEM-openssl.received','ML-KEM-512-PEM-openssl.alias') {
        Assert-Condition ((Get-Acl -LiteralPath $secret).AreAccessRulesProtected) "pkeyutl inherited directory ACL for $secret."
    }

    foreach ($algorithm in 'RSA','EC','ED25519') {
        "Windows key CLI testing $algorithm"
        $options = @()
        if ($algorithm -eq 'RSA') { $options = @('-pkeyopt','rsa_keygen_bits:2048') }
        if ($algorithm -eq 'EC') { $options = @('-pkeyopt','ec_paramgen_curve:prime256v1') }
        $nativeKey = "native-$algorithm.pem"
        $referenceKey = "ref-$algorithm.pem"
        Invoke-Checked $pki (@('genpkey','-algorithm',$algorithm,'-out',$nativeKey) + $options)
        "Windows genpkey created $algorithm"
        Invoke-Checked $OpenSsl @('pkey','-check','-noout','-in',$nativeKey)
        Invoke-Checked $OpenSsl @('pkey','-in',$nativeKey,'-pubout','-outform','DER','-out',"ref-$algorithm.spki")
        Invoke-Checked $pki @('pkey','-in',$nativeKey,'-check','-pubout','-outform','DER','-out',"native-$algorithm.spki")
        Assert-Condition ((Get-FileHash "ref-$algorithm.spki").Hash -eq (Get-FileHash "native-$algorithm.spki").Hash) "$algorithm public key differs."
        Invoke-Checked $pki @('pkey','-pubin','-pubcheck','-inform','DER','-in',"ref-$algorithm.spki",'-out',"pub-$algorithm.pem")
        Invoke-Checked $OpenSsl @('pkey','-pubin','-pubcheck','-noout','-in',"pub-$algorithm.pem")
        Invoke-Checked $OpenSsl (@('genpkey','-algorithm',$algorithm,'-out',$referenceKey) + $options)
        Invoke-Checked $pki @('pkey','-in',$referenceKey,'-check','-outform','DER','-out',"converted-$algorithm.der")
        Invoke-Checked $OpenSsl @('pkcs8','-topk8','-nocrypt','-in',$referenceKey,'-outform','DER','-out',"ref-$algorithm.der")
        Assert-Condition ((Get-FileHash "ref-$algorithm.der").Hash -eq (Get-FileHash "converted-$algorithm.der").Hash) "$algorithm private key differs."
        Invoke-Checked $pki @('pkey','-inform','DER','-in',"ref-$algorithm.der",'-out',"converted-$algorithm.pem")
        Invoke-Checked $OpenSsl @('pkey','-check','-noout','-in',"converted-$algorithm.pem")
        $view = Invoke-Checked $pki @('pkey','-in',$nativeKey,'-text_pub','-noout')
        Assert-Condition (($view -join ' ') -match 'public key' -and ($view -join ' ') -notmatch 'private') "Invalid public view for $algorithm."
        "Windows genpkey and pkey $algorithm passed OpenSSL private and public key interoperability"
    }
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_pkcs8.py'),$pki,$OpenSsl)
    & $pki genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out rejected.pem
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted an unsupported RSA size.'
    & $pki pkey -in native-EC.pem -pubin -out rejected.pem
    Assert-Condition ($LASTEXITCODE -ne 0 -and !(Test-Path rejected.pem)) 'Accepted a private key as a public key.'

    $digestInput = [byte[]]::new(98317)
    [Security.Cryptography.RandomNumberGenerator]::Fill($digestInput)
    [IO.File]::WriteAllBytes((Join-Path $stage 'digest-large'), $digestInput)
    [IO.File]::WriteAllBytes((Join-Path $stage 'digest-empty'), [byte[]]::new(0))
    $actual = Invoke-Checked $pki @('dgst','digest-large')
    $expected = Invoke-Checked $OpenSsl @('dgst','digest-large')
    Assert-Condition ($actual -ceq $expected) 'dgst default digest mismatch.'
    foreach ($alg in 'sha256','sha384','sha512') {
        foreach ($format in '-hex','-c','-r') {
            $argsForDigest = @('dgst',"-$alg",$format,'digest-empty','digest-large')
            $actual = Invoke-Checked $pki $argsForDigest
            $expected = Invoke-Checked $OpenSsl $argsForDigest
            Assert-Condition (($actual -join "`n") -ceq ($expected -join "`n")) "dgst $alg $format mismatch."
        }
        $argsForDigest = @('dgst',"-$alg",'-hmac',('k' * 150),'digest-large')
        $actual = Invoke-Checked $pki $argsForDigest
        $expected = Invoke-Checked $OpenSsl $argsForDigest
        Assert-Condition ($actual -ceq $expected) "dgst $alg HMAC mismatch."
        Invoke-Checked $pki @('dgst',"-$alg",'-binary','-out',"native-$alg.digest",'digest-large')
        Invoke-Checked $OpenSsl @('dgst',"-$alg",'-binary','-out',"ref-$alg.digest",'digest-large')
        Assert-Condition ((Get-FileHash "native-$alg.digest").Hash -eq (Get-FileHash "ref-$alg.digest").Hash) "dgst $alg binary mismatch."
        "Windows dgst $alg passed OpenSSL streaming, format and HMAC comparisons"
    }
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_mac.py'),$pki,$OpenSsl)
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_kdf.py'),$pki,$OpenSsl)
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_list.py'),$pki,$OpenSsl)
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_issuance.py'),$pki,$OpenSsl)
    foreach ($alg in 'RSA','EC') {
        Invoke-Checked $pki @('dgst','-sha256','-sign',"native-$alg.pem",'-out',"native-$alg.sig",'digest-large')
        Invoke-Checked $OpenSsl @('dgst','-sha256','-verify',"pub-$alg.pem",'-signature',"native-$alg.sig",'digest-large')
        Invoke-Checked $OpenSsl @('dgst','-sha256','-sign',"native-$alg.pem",'-out',"ref-$alg.sig",'digest-large')
        Invoke-Checked $pki @('dgst','-sha256','-verify',"pub-$alg.pem",'-signature',"ref-$alg.sig",'digest-large')
        & $pki dgst -sha256 -verify "pub-$alg.pem" -signature "ref-$alg.sig" digest-empty
        Assert-Condition ($LASTEXITCODE -ne 0) "dgst accepted altered $alg data."
        "Windows dgst $alg passed OpenSSL signatures in both directions and rejected tampering"
    }

    Invoke-Checked $pki @('genrsa','-out','cms-recipient.key','2048')
    Invoke-Checked $OpenSsl @('req','-new','-x509','-key','cms-recipient.key','-set_serial','1',
        '-subj','/CN=CMS Recipient','-addext','keyUsage=critical,keyEncipherment','-out','cms-recipient.pem')
    Invoke-Checked $OpenSsl @('req','-new','-x509','-key','cms-recipient.key','-set_serial','2',
        '-subj','/CN=CMS Recipient','-addext','keyUsage=critical,keyEncipherment','-out','cms-other.pem')
    Invoke-Checked $pki @('cms','-encrypt','-binary','-aes-256-gcm','-recip','cms-recipient.pem',
        '-in','cms.plain','-outform','DER','-out','cms-rsa-bhash.der')
    Invoke-Checked $OpenSsl @('cms','-decrypt','-binary','-inform','DER','-in','cms-rsa-bhash.der',
        '-recip','cms-recipient.pem','-inkey','cms-recipient.key','-out','cms-rsa-openssl.dec')
    Assert-Condition ((Get-FileHash -LiteralPath cms-rsa-openssl.dec).Hash -eq $cmsHash) 'OpenSSL RSA CMS plaintext differed.'
    $rsaEncrypt = @('cms','-encrypt','-binary','-aes-256-gcm','-in','cms.plain','-outform','DER',
        '-recip','cms-recipient.pem')
    Invoke-Checked $OpenSsl ($rsaEncrypt + @('-out','cms-rsa-oaep.der','-keyopt','rsa_padding_mode:oaep',
        '-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256'))
    Invoke-Checked $OpenSsl ($rsaEncrypt + @('-out','cms-rsa-legacy.der'))
    Invoke-Checked $pki @('cms','-decrypt','-binary','-inform','DER','-in','cms-rsa-oaep.der',
        '-recip','cms-recipient.pem','-inkey','cms-recipient.key','-out','cms-rsa-bhash.dec')
    Assert-Condition ((Get-FileHash -LiteralPath cms-rsa-bhash.dec).Hash -eq $cmsHash) 'Bhash OAEP CMS plaintext differed.'
    Invoke-Checked $pki @('cms','-decrypt','-in','cms-rsa-legacy.der','-inkey','cms-recipient.key',
        '-out','cms-rsa-bhash.dec')
    Assert-Condition ((Get-FileHash -LiteralPath cms-rsa-bhash.dec).Hash -eq $cmsHash) 'Bhash legacy CMS plaintext differed.'
    $rsaTampered = [IO.File]::ReadAllBytes((Join-Path $stage 'cms-rsa-oaep.der'))
    $rsaTampered[-1] = $rsaTampered[-1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-rsa-bad.der'), $rsaTampered)
    & $pki cms -decrypt -in cms-rsa-bad.der -inkey cms-recipient.key -out cms-rsa-bhash.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a tampered RSA CMS tag.'
    & $pki cms -decrypt -in cms-rsa-oaep.der -recip cms-other.pem -inkey cms-recipient.key -out cms-rsa-bhash.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a mismatched RSA CMS certificate.'
    Assert-Condition ((Get-FileHash -LiteralPath cms-rsa-bhash.dec).Hash -eq $cmsHash) 'Failed RSA CMS decryption changed the output.'
    Invoke-Checked $pki @('genrsa','-out','cms-wrong-rsa.key','2048')
    & $pki cms -decrypt -in cms-rsa-legacy.der -inkey cms-wrong-rsa.key -out cms-rsa-absent.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a wrong CMS RSA private key.'
    Assert-Condition (!(Test-Path -LiteralPath cms-rsa-absent.dec)) 'Failed RSA CMS decryption published output.'
    'Windows CMS RSA certificate recipients interoperated with OpenSSL both ways'

    Invoke-Checked $OpenSsl @('req','-new','-x509','-key','cms-wrong-rsa.key','-set_serial','3',
        '-subj','/CN=CMS Recipient','-addext','keyUsage=critical,keyEncipherment','-out','cms-second.pem')
    Invoke-Checked $pki @('cms','-encrypt','-binary','-aes-256-gcm','-in','cms.plain','-outform','DER',
        '-out','cms-multi-bhash.der','-recip','cms-second.pem','-recip','cms-recipient.pem')
    Invoke-Checked $OpenSsl @('cms','-cmsout','-inform','DER','-in','cms-multi-bhash.der',
        '-outform','DER','-out','cms-multi-canonical.der')
    Assert-Condition ((Get-FileHash cms-multi-canonical.der).Hash -eq
        (Get-FileHash cms-multi-bhash.der).Hash) 'CMS recipient encodings are not in DER order.'
    Invoke-Checked $OpenSsl @('cms','-encrypt','-binary','-aes-256-gcm','-in','cms.plain','-outform','DER',
        '-out','cms-multi-openssl.der','-recip','cms-recipient.pem','-keyopt','rsa_padding_mode:oaep',
        '-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256','-recip','cms-second.pem')
    foreach ($suffix in 'recipient','second') {
        $key = 'cms-recipient.key'
        if ($suffix -eq 'second') { $key = 'cms-wrong-rsa.key' }
        Invoke-Checked $OpenSsl @('cms','-decrypt','-binary','-inform','DER','-in','cms-multi-bhash.der',
            '-recip',"cms-$suffix.pem",'-inkey',$key,'-out',"cms-multi-openssl-$suffix.dec")
        Assert-Condition ((Get-FileHash "cms-multi-openssl-$suffix.dec").Hash -eq $cmsHash) 'OpenSSL multi-recipient plaintext differed.'
        Invoke-Checked $pki @('cms','-decrypt','-binary','-inform','DER','-in','cms-multi-openssl.der',
            '-recip',"cms-$suffix.pem",'-inkey',$key,'-out',"cms-multi-bhash-$suffix.dec")
        Assert-Condition ((Get-FileHash "cms-multi-bhash-$suffix.dec").Hash -eq $cmsHash) 'Bhash multi-recipient plaintext differed.'
        Invoke-Checked $pki @('cms','-decrypt','-in','cms-multi-openssl.der','-inkey',$key,
            '-out',"cms-multi-key-$suffix.dec")
        Assert-Condition ((Get-FileHash "cms-multi-key-$suffix.dec").Hash -eq $cmsHash) 'Bhash key-only multi-recipient plaintext differed.'
    }
    Invoke-Checked $pki @('genrsa','-out','cms-unlisted.key','2048')
    & $pki cms -decrypt -in cms-multi-openssl.der -inkey cms-unlisted.key -out cms-multi-absent.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'An unlisted key decrypted a multi-recipient CMS message.'
    Assert-Condition (!(Test-Path -LiteralPath cms-multi-absent.dec)) 'An unlisted key created an output file.'
    $multiTampered = [IO.File]::ReadAllBytes((Join-Path $stage 'cms-multi-openssl.der'))
    $multiTampered[-1] = $multiTampered[-1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-multi-bad.der'), $multiTampered)
    & $pki cms -decrypt -in cms-multi-bad.der -inkey cms-wrong-rsa.key -out cms-multi-key-second.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a tampered multi-recipient CMS message.'
    Assert-Condition ((Get-FileHash cms-multi-key-second.dec).Hash -eq $cmsHash) 'Failed CMS decryption changed the output.'
    'Windows CMS AES-256-GCM interoperated with OpenSSL for both certificate recipients'

    foreach ($format in 'PEM','SMIME') {
        Invoke-Checked $pki @('cms','-encrypt','-binary','-aes-256-gcm','-in','cms.plain',
            '-outform',$format,'-out',"cms-$format-bhash",'-recip','cms-recipient.pem','-recip','cms-second.pem')
        Invoke-Checked $OpenSsl @('cms','-encrypt','-binary','-aes-256-gcm','-in','cms.plain','-crlfeol',
            '-outform',$format,'-out',"cms-$format-openssl",'-recip','cms-recipient.pem',
            '-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256','-keyopt','rsa_mgf1_md:sha256',
            '-recip','cms-second.pem')
        foreach ($suffix in 'recipient','second') {
            $key = 'cms-recipient.key'
            if ($suffix -eq 'second') { $key = 'cms-wrong-rsa.key' }
            $opensslPlain = "cms-$format-openssl-$suffix.dec"
            $bhashPlain = "cms-$format-bhash-$suffix.dec"
            Invoke-Checked $OpenSsl @('cms','-decrypt','-binary','-inform',$format,'-in',"cms-$format-bhash",
                '-recip',"cms-$suffix.pem",'-inkey',$key,'-out',$opensslPlain)
            Invoke-Checked $pki @('cms','-decrypt','-binary','-inform',$format,'-in',"cms-$format-openssl",
                '-recip',"cms-$suffix.pem",'-inkey',$key,'-out',$bhashPlain)
            Assert-Condition ((Get-FileHash $opensslPlain).Hash -eq $cmsHash) "OpenSSL $format plaintext differed."
            Assert-Condition ((Get-FileHash $bhashPlain).Hash -eq $cmsHash) "Bhash $format plaintext differed."
        }
        Invoke-Checked $OpenSsl @('cms','-cmsout','-inform','DER','-in','cms-multi-bad.der',
            '-outform',$format,'-out',"cms-$format-bad")
        & $pki cms -decrypt -inform $format -in "cms-$format-bad" -inkey cms-wrong-rsa.key -out "cms-$format-bhash-second.dec"
        Assert-Condition ($LASTEXITCODE -ne 0) "Accepted a tampered $format CMS message."
        Assert-Condition ((Get-FileHash "cms-$format-bhash-second.dec").Hash -eq $cmsHash) 'Failed CMS decryption changed the output.'
    }
    $mail = [IO.File]::ReadAllText((Join-Path $stage 'cms-SMIME-openssl'))
    $folded = $mail.Replace('Content-Type: ', "cOnTeNt-TyPe:`r`n`t")
    Assert-Condition ($folded -cne $mail) 'The S/MIME folding fixture was not changed.'
    [IO.File]::WriteAllText((Join-Path $stage 'cms-SMIME-folded'), $folded)
    Invoke-Checked $pki @('cms','-decrypt','-inform','SMIME','-in','cms-SMIME-folded',
        '-inkey','cms-wrong-rsa.key','-out','cms-SMIME-folded.dec')
    Assert-Condition ((Get-FileHash cms-SMIME-folded.dec).Hash -eq $cmsHash) 'Folded S/MIME plaintext differed.'
    $duplicate = $mail.Replace('Content-Transfer-Encoding: base64', "Content-Transfer-Encoding: base64`r`nContent-Transfer-Encoding: base64")
    [IO.File]::WriteAllText((Join-Path $stage 'cms-SMIME-duplicate'), $duplicate)
    & $pki cms -decrypt -inform SMIME -in cms-SMIME-duplicate -inkey cms-recipient.key -out cms-SMIME-absent
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted duplicate S/MIME transfer headers.'
    Assert-Condition (!(Test-Path -LiteralPath cms-SMIME-absent)) 'Malformed S/MIME published output.'
    'Windows multi-recipient CMS PEM and S/MIME interoperated with OpenSSL both ways'

    Invoke-Checked $OpenSsl @('req','-new','-x509','-key','cms-unlisted.key','-subj','/CN=CMS Signing Root',
        '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',
        '-out','cms-sign-ca.pem')
    Invoke-Checked $OpenSsl @('req','-new','-key','cms-recipient.key','-subj','/CN=CMS Signer',
        '-out','cms-sign.csr')
    [IO.File]::WriteAllLines((Join-Path $stage 'cms-sign.ext'), @(
        'basicConstraints=critical,CA:FALSE','keyUsage=critical,digitalSignature','extendedKeyUsage=emailProtection'))
    Invoke-Checked $OpenSsl @('req','-new','-x509','-newkey','rsa:2048','-noenc','-keyout','cms-sign-ca2.key',
        '-subj','/CN=Second CMS Signing Root','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign','-out','cms-sign-ca2.pem')
    Invoke-Checked $OpenSsl @('req','-new','-key','cms-wrong-rsa.key','-subj','/CN=Second CMS Signer',
        '-out','cms-sign2.csr')
    [IO.File]::WriteAllLines((Join-Path $stage 'cms-sign-issuer.ext'), @(
        'basicConstraints=critical,CA:TRUE,pathlen:0','keyUsage=critical,keyCertSign,cRLSign'))
    foreach ($issuer in 'cms-sign-issuer','cms-sign-issuer2') {
        Invoke-Checked $OpenSsl @('genrsa','-out',"$issuer.key",'2048')
        Invoke-Checked $OpenSsl @('req','-new','-key',"$issuer.key",'-subj',"/CN=$issuer",'-out',"$issuer.csr")
    }
    Invoke-Checked $OpenSsl @('x509','-req','-in','cms-sign-issuer.csr','-CA','cms-sign-ca.pem','-CAkey','cms-unlisted.key',
        '-set_serial','1','-extfile','cms-sign-issuer.ext','-out','cms-sign-issuer.pem')
    Invoke-Checked $OpenSsl @('x509','-req','-in','cms-sign-issuer2.csr','-CA','cms-sign-ca2.pem','-CAkey','cms-sign-ca2.key',
        '-set_serial','1','-extfile','cms-sign-issuer.ext','-out','cms-sign-issuer2.pem')
    Invoke-Checked $OpenSsl @('x509','-req','-in','cms-sign.csr','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-set_serial','1','-extfile','cms-sign.ext','-out','cms-signer.pem')
    Invoke-Checked $OpenSsl @('x509','-req','-in','cms-sign2.csr','-CA','cms-sign-issuer2.pem','-CAkey','cms-sign-issuer2.key',
        '-set_serial','1','-extfile','cms-sign.ext','-out','cms-signer2.pem')
    Get-Content cms-sign-ca.pem,cms-sign-ca2.pem | Set-Content -Encoding ascii cms-sign-roots.pem
    Get-Content cms-sign-issuer2.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii cms-sign-intermediates.pem
    $signers = @('-signer','cms-signer2.pem','-inkey','cms-wrong-rsa.key','-signer','cms-signer.pem','-inkey','cms-recipient.key')
    $signedContent = [IO.File]::ReadAllBytes((Join-Path $stage 'cms.plain'))
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-sign.plain'), [byte[]]($signedContent + @(0,13,10)))
    $signedHash = (Get-FileHash cms-sign.plain).Hash
    foreach ($format in 'DER','PEM','SMIME') {
        foreach ($mode in 'detached','attached') {
            $signOptions = @()
            $contentOptions = @()
            if ($mode -eq 'attached') { $signOptions = @('-nodetach') }
            elseif ($format -ne 'SMIME') { $contentOptions = @('-content','cms-sign.plain') }
            $base = "cms-sign-$format-$mode"
            $sign = @('cms','-sign','-binary','-md','sha256','-in','cms-sign.plain','-outform',$format,
                '-certfile','cms-sign-intermediates.pem') + $signers + $signOptions
            $verify = @('cms','-verify','-binary','-CAfile','cms-sign-roots.pem','-inform',$format) + $contentOptions
            Invoke-Checked $pki ($sign + @('-out',"$base-bhash"))
            Invoke-Checked $OpenSsl ($verify + @('-in',"$base-bhash",'-out',"$base-openssl.dec",'-signer',"$base-verified.pem"))
            Assert-Condition ((Get-FileHash "$base-openssl.dec").Hash -eq $signedHash) "OpenSSL $format $mode verified different bytes."
            Assert-Condition (@(Select-String '^-----BEGIN CERTIFICATE-----' "$base-verified.pem").Count -eq 2) "OpenSSL $format $mode expected two signers."
            Invoke-Checked $OpenSsl ($sign + @('-out',"$base-openssl"))
            Invoke-Checked $pki ($verify + @('-in',"$base-openssl",'-out',"$base-bhash.dec"))
            Assert-Condition ((Get-FileHash "$base-bhash.dec").Hash -eq $signedHash) "Bhash $format $mode verified different bytes."
        }
    }
    Invoke-Checked $OpenSsl @('cms','-sign','-binary','-noattr','-md','sha256','-signer','cms-signer.pem',
        '-inkey','cms-recipient.key','-in','cms-sign.plain','-outform','DER','-out','cms-sign-noattr.der')
    Invoke-Checked $pki @('cms','-verify','-CAfile','cms-sign-ca.pem','-certfile','cms-sign-issuer.pem','-in','cms-sign-noattr.der',
        '-content','cms-sign.plain','-out','cms-sign-noattr.dec')
    Assert-Condition ((Get-FileHash cms-sign-noattr.dec).Hash -eq $signedHash) 'CMS without signed attributes differed.'
    $changed = [IO.File]::ReadAllBytes((Join-Path $stage 'cms-sign.plain'))
    $changed[0] = $changed[0] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-sign-changed'), $changed)
    $badSignature = [IO.File]::ReadAllBytes((Join-Path $stage 'cms-sign-DER-detached-openssl'))
    $badSignature[-1] = $badSignature[-1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $stage 'cms-sign-bad.der'), $badSignature)
    & $pki cms -verify -CAfile cms-sign-roots.pem -in cms-sign-bad.der -content cms-sign.plain -out cms-sign-noattr.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a changed CMS signature.'
    & $pki cms -verify -noverify -in cms-sign-bad.der -content cms-sign.plain -out cms-sign-noattr.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a changed CMS signature in signature-only mode.'
    & $pki cms -verify -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-openssl -content cms-sign-changed -out cms-sign-noattr.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted changed detached CMS content.'
    foreach ($root in 'cms-sign-ca.pem','cms-sign-ca2.pem') {
        & $pki cms -verify -CAfile $root -in cms-sign-DER-detached-openssl -content cms-sign.plain -out cms-sign-noattr.dec
        Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a CMS message with only one signer trusted.'
    }
    Get-Content cms-sign-issuer.pem,cms-sign-ca2.pem | Set-Content -Encoding ascii cms-sign-incomplete.pem
    Invoke-Checked $pki (@('cms','-sign','-binary','-certfile','cms-sign-incomplete.pem',
        '-in','cms-sign.plain','-out','cms-sign-incomplete.der') + $signers)
    Get-Content cms-sign-intermediates.pem,cms-sign-ca2.pem | Set-Content -Encoding ascii cms-sign-with-root.pem
    Invoke-Checked $pki (@('cms','-sign','-binary','-certfile','cms-sign-with-root.pem',
        '-in','cms-sign.plain','-out','cms-sign-with-root.der') + $signers)
    & $pki cms -verify -CAfile cms-sign-roots.pem -in cms-sign-incomplete.der -content cms-sign.plain -out cms-sign-noattr.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a CMS chain with a missing intermediate.'
    & $pki cms -verify -CAfile cms-sign-ca.pem -in cms-sign-with-root.der -content cms-sign.plain -out cms-sign-noattr.dec
    Assert-Condition ($LASTEXITCODE -ne 0) 'Trusted a root supplied by a CMS message.'
    & $pki cms -sign -certfile cms-sign.ext -in cms-sign.plain -out cms-sign-noattr.dec @signers
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a malformed CMS certfile.'
    & $pki cms -sign -in cms-sign.plain -out cms-sign-noattr.dec -signer cms-signer.pem -inkey cms-recipient.key -signer cms-signer2.pem
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a missing CMS signer key.'
    & $pki cms -sign -in cms-sign.plain -out cms-sign-noattr.dec -signer cms-signer.pem -inkey cms-recipient.key -signer cms-signer2.pem -inkey cms-recipient.key
    Assert-Condition ($LASTEXITCODE -ne 0) 'Accepted a mismatched CMS signer key.'
    Assert-Condition ((Get-FileHash cms-sign-noattr.dec).Hash -eq $signedHash) 'CMS verification failure changed the output.'
    'Windows CMS signers with certfile intermediates interoperated with OpenSSL in DER, PEM and S/MIME'

    New-Item -ItemType File -Path cms-crl-index.txt | Out-Null
    foreach ($ca in 'cms-sign-ca','cms-sign-ca2','cms-sign-issuer','cms-sign-issuer2') {
        $caKey = "$ca.key"
        if ($ca -eq 'cms-sign-ca') { $caKey = 'cms-unlisted.key' }
        Invoke-Checked $pki @('crl','-CA',"$ca.pem",'-CAkey',$caKey,'-out',"$ca-bhash.crl")
        @('[ca]','default_ca = issuer','[issuer]','database = cms-crl-index.txt',
            "certificate = $ca.pem","private_key = $caKey",'default_md = sha256',
            'default_crl_days = 1') | Set-Content -Encoding ascii cms-crl.cnf
        Invoke-Checked $OpenSsl @('ca','-config','cms-crl.cnf','-gencrl','-out',"$ca-openssl.crl")
    }
    foreach ($tool in 'bhash','openssl') {
        Get-Content cms-sign-roots.pem,"cms-sign-ca-$tool.crl","cms-sign-ca2-$tool.crl",
            "cms-sign-issuer-$tool.crl","cms-sign-issuer2-$tool.crl" | Set-Content -Encoding ascii "cms-crl-$tool.pem"
    }
    $verifyCrl = @('cms','-verify','-binary','-inform','DER','-content','cms-sign.plain')
    Invoke-Checked $OpenSsl ($verifyCrl + @('-out','cms-crl-reference.dec','-CAfile','cms-crl-bhash.pem',
        '-crl_check_all','-in','cms-sign-DER-detached-bhash'))
    Assert-Condition ((Get-FileHash cms-crl-reference.dec).Hash -eq $signedHash) 'OpenSSL CRL verification differed.'
    Invoke-Checked $pki ($verifyCrl + @('-out','cms-crl.dec','-CAfile','cms-crl-openssl.pem',
        '-crl_check_all','-in','cms-sign-DER-detached-openssl'))
    Assert-Condition ((Get-FileHash cms-crl.dec).Hash -eq $signedHash) 'Bhash CRL verification differed.'

    Invoke-Checked $pki @('crl','-CA','cms-sign-issuer2.pem','-CAkey','cms-sign-issuer2.key',
        '-revoke','cms-signer2.pem','-out','cms-crl-revoked-signer.crl')
    Invoke-Checked $pki @('crl','-CA','cms-sign-ca2.pem','-CAkey','cms-sign-ca2.key',
        '-revoke','cms-sign-issuer2.pem','-out','cms-crl-revoked-issuer.crl')
    Get-Content cms-sign-ca-openssl.crl,cms-sign-ca2-openssl.crl,cms-sign-issuer-openssl.crl,cms-crl-revoked-signer.crl |
        Set-Content -Encoding ascii cms-crl-signer.crl
    Get-Content cms-sign-ca-openssl.crl,cms-sign-issuer-openssl.crl,cms-sign-issuer2-openssl.crl,cms-crl-revoked-issuer.crl |
        Set-Content -Encoding ascii cms-crl-issuer.crl
    Get-Content cms-sign-issuer-openssl.crl,cms-sign-issuer2-openssl.crl | Set-Content -Encoding ascii cms-crl-missing-issuer.crl
    Invoke-Checked $OpenSsl @('crl','-in','cms-sign-issuer2-openssl.crl','-badsig','-out','cms-crl-badsig.crl')
    Get-Content cms-sign-ca-openssl.crl,cms-sign-ca2-openssl.crl,cms-sign-issuer-openssl.crl,cms-crl-badsig.crl |
        Set-Content -Encoding ascii cms-crl-invalid.crl
    Invoke-Checked $OpenSsl @('ca','-config','cms-crl.cnf','-gencrl','-crl_lastupdate','20000101000000Z',
        '-crl_nextupdate','20000102000000Z','-out','cms-crl-expired.crl')
    Get-Content cms-sign-ca-openssl.crl,cms-sign-ca2-openssl.crl,cms-sign-issuer-openssl.crl,cms-crl-expired.crl |
        Set-Content -Encoding ascii cms-crl-stale.crl
    foreach ($kind in 'signer','issuer','missing-issuer','invalid','stale') {
        Get-Content cms-sign-roots.pem,"cms-crl-$kind.crl" | Set-Content -Encoding ascii "cms-crl-$kind.pem"
        & $OpenSsl @verifyCrl -out cms-crl-reference.dec -CAfile "cms-crl-$kind.pem" -crl_check_all -in cms-sign-DER-detached-bhash
        Assert-Condition ($LASTEXITCODE -ne 0) "OpenSSL accepted the $kind CRL case."
        $check = $verifyCrl + @('-out','cms-crl.dec','-CAfile','cms-sign-roots.pem','-CRLfile',"cms-crl-$kind.crl",
            '-crl_check_all','-in','cms-sign-DER-detached-openssl')
        & $pki @check
        Assert-Condition ($LASTEXITCODE -ne 0) "Bhash accepted the $kind CRL case."
        Assert-Condition ((Get-FileHash cms-crl.dec).Hash -eq $signedHash) 'Failed CRL verification changed output.'
    }
    Invoke-Checked $pki ($verifyCrl + @('-out','cms-crl.dec','-CAfile','cms-sign-roots.pem','-CRLfile','cms-crl-missing-issuer.crl',
        '-crl_check','-in','cms-sign-DER-detached-openssl'))
    Assert-Condition ((Get-FileHash cms-crl.dec).Hash -eq $signedHash) 'Signer-only CRL verification differed.'
    'Windows CMS CRL checks interoperated with OpenSSL and rejected revoked signers and intermediate CAs'

    Invoke-Checked $OpenSsl @('genrsa','-out','cms-ocsp.key','2048')
    Invoke-Checked $OpenSsl @('req','-new','-key','cms-ocsp.key','-subj','/CN=CMS OCSP Responder','-out','cms-ocsp.csr')
    @('keyUsage=critical,digitalSignature','extendedKeyUsage=OCSPSigning','noCheck=ignored') |
        Set-Content -Encoding ascii cms-ocsp.ext
    Invoke-Checked $OpenSsl @('x509','-req','-in','cms-ocsp.csr','-CA','cms-sign-issuer.pem',
        '-CAkey','cms-sign-issuer.key','-set_serial','2','-extfile','cms-ocsp.ext','-out','cms-ocsp.pem')
    $ocspEnd = [DateTime]::UtcNow.AddDays(1).ToString("yyMMddHHmmss'Z'")
    $ocspNow = [DateTime]::UtcNow.ToString("yyMMddHHmmss'Z'")
    ("V","$ocspEnd","","01","unknown","/CN=Issued certificate" -join [char]9) | Set-Content -Encoding ascii cms-ocsp-good.txt
    ("R","$ocspEnd","$ocspNow","01","unknown","/CN=Revoked certificate" -join [char]9) | Set-Content -Encoding ascii cms-ocsp-revoked.txt
    New-Item -ItemType File -Path cms-ocsp-unknown.txt | Out-Null
    function Write-OcspResponse($Index, $Ca, $Cert, $Responder, $Key, $Output, [string[]] $Options) {
        Invoke-Checked $OpenSsl (@('ocsp','-index',"cms-ocsp-$Index.txt",'-CA',"$Ca.pem",'-issuer',"$Ca.pem",
            '-rsigner',"$Responder.pem",'-rkey',"$Key.key",'-rmd','sha256','-no_nonce') + $Options +
            @('-cert',"$Cert.pem",'-respout',"$Output.der"))
    }
    Write-OcspResponse good cms-sign-ca cms-sign-issuer cms-sign-ca cms-unlisted cms-ocsp-root @('-ndays','1')
    Write-OcspResponse good cms-sign-ca2 cms-sign-issuer2 cms-sign-ca2 cms-sign-ca2 cms-ocsp-root2 @('-ndays','1')
    Write-OcspResponse good cms-sign-issuer cms-signer cms-ocsp cms-ocsp cms-ocsp-signer @('-ndays','1','-sha256','-resp_key_id')
    Write-OcspResponse good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-signer2 @('-ndays','1')
    Invoke-Checked $OpenSsl @('ocsp','-respin','cms-ocsp-signer.der','-issuer','cms-sign-issuer.pem','-sha256',
        '-cert','cms-signer.pem','-no_nonce','-verify_other','cms-sign-issuer.pem','-CAfile','cms-sign-roots.pem')
    Write-OcspResponse revoked cms-sign-ca2 cms-sign-issuer2 cms-sign-ca2 cms-sign-ca2 cms-ocsp-revoked-issuer @('-ndays','1')
    Write-OcspResponse revoked cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-revoked-signer @('-ndays','1')
    Write-OcspResponse unknown cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-unknown @('-ndays','1')
    Write-OcspResponse good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-badsig @('-ndays','1','-badsig')
    Write-OcspResponse good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-no-expiry @()
    Write-OcspResponse good cms-sign-issuer2 cms-signer2 cms-signer2 cms-wrong-rsa cms-ocsp-unauthorized @('-ndays','1')
    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_ocsp.py'),$pki,$OpenSsl)

    $ocspVerify = $verifyCrl + @('-out','cms-ocsp.dec','-CAfile','cms-sign-roots.pem','-in','cms-sign-DER-detached-openssl')
    $ocspBase = @('-OCSPfile','cms-ocsp-root.der','-OCSPfile','cms-ocsp-root2.der','-OCSPfile','cms-ocsp-signer.der')
    Invoke-Checked $pki ($ocspVerify + $ocspBase + @('-OCSPfile','cms-ocsp-signer2.der'))
    Assert-Condition ((Get-FileHash cms-ocsp.dec).Hash -eq $signedHash) 'Bhash OCSP verification differed.'
    Invoke-Checked $OpenSsl ($verifyCrl + @('-out','cms-ocsp-reference.dec','-CAfile','cms-sign-roots.pem',
        '-in','cms-sign-DER-detached-bhash'))
    Assert-Condition ((Get-FileHash cms-ocsp-reference.dec).Hash -eq $signedHash) 'OpenSSL CMS verification differed.'
    foreach ($bad in 'revoked-signer','unknown','badsig','no-expiry','unauthorized') {
        & $pki @ocspVerify @ocspBase -OCSPfile "cms-ocsp-$bad.der"
        Assert-Condition ($LASTEXITCODE -ne 0) "Bhash accepted the $bad OCSP response."
    }
    foreach ($issuerStatus in 'cms-ocsp-revoked-issuer.der','cms-ocsp-signer.der') {
        $check = $ocspVerify + @('-OCSPfile','cms-ocsp-root.der','-OCSPfile',$issuerStatus,
            '-OCSPfile','cms-ocsp-signer.der','-OCSPfile','cms-ocsp-signer2.der')
        & $pki @check
        Assert-Condition ($LASTEXITCODE -ne 0) 'Bhash accepted a revoked intermediate or missing OCSP status.'
    }
    Assert-Condition ((Get-FileHash cms-ocsp.dec).Hash -eq $signedHash) 'Failed OCSP verification changed output.'
    'Windows CMS OCSP verification accepted OpenSSL responses and rejected revoked signers and intermediates'

    Invoke-Checked $pki @('genrsa','-out','root.key','2048')
    Invoke-Checked $pki @('req','-new','-x509','-key','root.key','-subj','/CN=Windows Root','-out','root.pem')
    Invoke-Checked $pki @('ca','-init','-CA','root.pem','-db','db')
    Invoke-Checked $pki @('genrsa','-out','leaf.key','2048')
    Invoke-Checked $pki @('req','-new','-key','leaf.key','-subj','/CN=localhost','-out','leaf.csr')
    foreach ($label in @('first','second','third')) {
        Invoke-Checked $pki @('x509','-req','-db','db','-in','leaf.csr','-CA','root.pem',
            '-CAkey','root.key','-out',"$label.pem")
    }
    Assert-Condition ((Get-Acl -LiteralPath root.key).AreAccessRulesProtected) 'The private key inherited its directory ACL.'
    foreach ($label in @('first','second')) {
        Invoke-Checked $pki @('ca','-revoke',"$label.pem",'-CA','root.pem','-db','db')
    }
    Invoke-Checked $pki @('ca','-gencrl','-CA','root.pem','-CAkey','root.key','-db','db','-out','revoked.crl')
    Invoke-Checked $OpenSsl @('crl','-in','revoked.crl','-CAfile','root.pem','-verify','-noout')
    $crlText = Invoke-Checked $OpenSsl @('crl','-in','revoked.crl','-noout','-text')
    Assert-Condition (@($crlText | Where-Object { $_ -match '\bSerial Number:' }).Count -eq 2) 'The CRL did not contain both revocations.'
    Invoke-Checked $OpenSsl @('verify','-CAfile','root.pem','-CRLfile','revoked.crl','-crl_check','third.pem')
    & $pki verify -CAfile root.pem -CRLfile revoked.crl -crl_check first.pem
    Assert-Condition ($LASTEXITCODE -eq 2) 'Bhash did not report the revoked certificate.'

    [IO.File]::WriteAllText((Join-Path $stage 'password.txt'),'windows-test-password')
    $capath = (New-Item -ItemType Directory -Path (Join-Path $stage 'hashed trust')).FullName
    $hashName = (Invoke-Checked $OpenSsl @('x509','-in','root.pem','-noout','-subject_hash')).Trim()

    foreach ($algorithm in 'RSA','EC','ED25519') {
        $cert = "inspect-$algorithm.pem"
        $der = "inspect-$algorithm.der"
        Invoke-Checked $OpenSsl @('req','-new','-x509','-key',"native-$algorithm.pem",'-days','2',
            '-set_serial','0x80AB','-subj','/C=US/O=Example Labs/CN=site.example.test',
            '-addext','subjectAltName=DNS:site.example.test,IP:127.0.0.1','-out',$cert)
        Invoke-Checked $OpenSsl @('x509','-in',$cert,'-outform','DER','-out',$der)
        Invoke-Checked $pki @('x509','-in',$cert,'-outform','DER','-out',"actual-$algorithm.der")
        Assert-Condition ((Get-FileHash $der).Hash -eq (Get-FileHash "actual-$algorithm.der").Hash) "Wrong $algorithm DER."
        Invoke-Checked $pki @('x509','-inform','DER','-in',$der,'-out',"actual-$algorithm.pem")
        Invoke-Checked $OpenSsl @('x509','-in',"actual-$algorithm.pem",'-outform','DER','-out',"roundtrip-$algorithm.der")
        Assert-Condition ((Get-FileHash $der).Hash -eq (Get-FileHash "roundtrip-$algorithm.der").Hash) "Wrong $algorithm PEM."
        foreach ($field in '-subject','-issuer','-serial','-dates','-fingerprint','-pubkey','-subject_hash','-issuer_hash') {
            $expected = Invoke-Checked $OpenSsl @('x509','-in',$cert,'-noout',$field)
            $actual = Invoke-Checked $pki @('x509','-inform','DER','-in',$der,'-noout',$field)
            Assert-Condition (($expected -join "`n") -ceq ($actual -join "`n")) "x509 $field mismatch for $algorithm. Expected $expected. Got $actual."
        }
        $argsForCert = @('x509','-in',$cert,'-noout','-sha256','-fingerprint','-ext','subjectAltName,subjectKeyIdentifier')
        $expected = Invoke-Checked $OpenSsl $argsForCert
        $actual = Invoke-Checked $pki $argsForCert
        Assert-Condition (($expected -join "`n") -ceq ($actual -join "`n")) "Wrong $algorithm SHA-256 fingerprint or SAN. Expected $expected. Got $actual."
        $report = (Invoke-Checked $pki @('x509','-in',$cert,'-text','-noout')) -join "`n"
        Assert-Condition ($report -match 'DNS:site.example.test' -and $report -match 'Signature Value:') "Incomplete $algorithm inspection."
        "Windows x509 $algorithm passed OpenSSL inspection and PEM/DER interoperability"
    }
    Invoke-Checked $pki @('x509','-in','root.pem','-checkend','0','-noout')
    & $pki x509 -in inspect-EC.pem -checkend 31536000 -noout
    Assert-Condition ($LASTEXITCODE -ne 0) 'x509 did not report upcoming expiry.'
    $broken = [IO.File]::ReadAllBytes((Join-Path $stage 'inspect-EC.der'))
    [IO.File]::WriteAllBytes((Join-Path $stage 'truncated.der'), $broken[0..($broken.Length-2)])
    & $pki x509 -inform DER -in truncated.der -out rejected.crt
    Assert-Condition ($LASTEXITCODE -ne 0 -and !(Test-Path rejected.crt)) 'x509 accepted a truncated certificate.'
    Copy-Item -LiteralPath root.pem -Destination (Join-Path $capath "$hashName.0")
    Invoke-Checked $pki @('pkcs12','-export','-chain','-inkey','leaf.key','-in','third.pem',
        '-CApath',$capath,'-passout','file:password.txt','-out','bhash.p12')
    Invoke-Checked $OpenSsl @('pkcs12','-in','bhash.p12','-passin','file:password.txt','-nocerts','-noenc','-out','reference.key')
    Invoke-Checked $OpenSsl @('pkcs12','-in','bhash.p12','-passin','file:password.txt','-nokeys','-cacerts','-out','reference-root.pem')
    Invoke-Checked $OpenSsl @('verify','-CAfile','reference-root.pem','third.pem')
    Invoke-Checked $OpenSsl @('pkcs12','-export','-inkey','leaf.key','-in','third.pem','-certfile','root.pem',
        '-passout','file:password.txt','-out','reference.p12')
    Invoke-Checked $pki @('pkcs12','-in','reference.p12','-passin','file:password.txt','-noenc','-out','bhash-import.pem')
    $expected = Invoke-Checked $OpenSsl @('pkey','-in','leaf.key','-pubout')
    foreach ($recovered in @('reference.key','bhash-import.pem')) {
        $actual = Invoke-Checked $OpenSsl @('pkey','-in',$recovered,'-pubout')
        Assert-Condition (($expected -join ' ') -ceq ($actual -join ' ')) 'The PFX key changed during exchange.'
    }
    Assert-Condition (@(Select-String -LiteralPath bhash-import.pem -SimpleMatch '-----BEGIN CERTIFICATE-----').Count -eq 2) 'The PFX import lost a certificate.'
    $env:SSL_CERT_FILE = $null
    $env:SSL_CERT_DIR = $null
    & $pki pkcs12 -export -chain -inkey leaf.key -in third.pem -passout file:password.txt -out untrusted.p12
    Assert-Condition ($LASTEXITCODE -ne 0) 'Windows system trust accepted the uninstalled test CA.'
    Assert-Condition (!(Test-Path -LiteralPath untrusted.p12)) 'The rejected export wrote a file.'
    $env:SSL_CERT_FILE = Join-Path $stage 'root.pem'
    $env:SSL_CERT_DIR = ''
    Invoke-Checked $pki @('pkcs12','-export','-chain','-inkey','leaf.key','-in','third.pem',
        '-passout','file:password.txt','-out','default.p12')
    'Windows CA database, CRL, PKCS#12 and trust override passed'
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName)
    "Windows Bhash TLS 1.3 server memory BIO interoperated with $version"

    $reserve = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $reserve.Start()
    $port = $reserve.LocalEndpoint.Port
    $reserve.Stop()
    $psk = '01' + ('00' * 31)
    $tlsArguments = @('-tls1_3','-groups','X25519','-ciphersuites','TLS_CHACHA20_POLY1305_SHA256',
        '-psk',$psk,'-psk_identity','windows-interop')
    $launch = @{
        FilePath = $OpenSsl; WorkingDirectory = $stage; WindowStyle = 'Hidden'; PassThru = $true
        ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-nocert','-www') + $tlsArguments
        RedirectStandardOutput = Join-Path $stage 'server.log'
        RedirectStandardError = Join-Path $stage 'server.err'
    }
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    Invoke-Checked $peer @('client',"$port")
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'listen.port')
    $nativeServer = $listener.Process
    $launch = @{
        FilePath = $peer; WorkingDirectory = $stage; WindowStyle = 'Hidden'; PassThru = $true
        ArgumentList = @('peer',"$($listener.Port)")
        RedirectStandardOutput = Join-Path $stage 'client.out'
        RedirectStandardError = Join-Path $stage 'client.err'
    }
    $nativeClient = Start-Process @launch
    Wait-Success $nativeServer
    Wait-Success $nativeClient
    "Windows TLS 1.3 loopback passed with both Bhash roles and a reference server ($version)"

    Invoke-Checked $OpenSsl @('genpkey','-algorithm','ED25519','-outform','DER','-out','server-key.der')
    Invoke-Checked $OpenSsl @('req','-new','-key','server-key.der','-keyform','DER',
        '-subj','/CN=Windows TLS Fixture','-out','server.csr')
    [IO.File]::WriteAllLines((Join-Path $stage 'server.ext'), @(
        'basicConstraints=critical,CA:FALSE',
        'keyUsage=critical,digitalSignature',
        'extendedKeyUsage=serverAuth',
        'subjectAltName=DNS:server.example.test'
    ))
    Invoke-Checked $OpenSsl @('x509','-req','-in','server.csr','-CA','root.pem','-CAkey','root.key',
        '-CAcreateserial','-extfile','server.ext','-sha256','-days','1','-outform','DER','-out','server.der')
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'x509.port') 'x509'
    $nativeServer = $listener.Process
    try {
        Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'x509')
    } catch {
        if ($nativeServer.WaitForExit(1000)) {
            Write-Host "X.509 listener exited with status $($nativeServer.ExitCode)"
        }
        throw
    }
    Wait-Success $nativeServer
    "$version client rejected the wrong hostname and passed X.509 TLS 1.3 TCP loopback and close_notify"

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'ed-bhash.port') 'x509'
    $nativeServer = $listener.Process
    Invoke-Checked $peer @('verify',"$($listener.Port)",'ed')
    Wait-Success $nativeServer
    'Windows Bhash client verified the Ed25519 Bhash server over TLS 1.3 loopback'

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'alpn.port') 'xalpn'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'xalpn')
    Wait-Success $nativeServer
    "Windows ALPN OpenSSL client to Bhash server selected h2 by server preference"

    Invoke-Checked $OpenSsl @('req','-new','-x509','-newkey','ED25519','-noenc','-keyout','ed-root.key',
        '-subj','/CN=Ed25519 Root','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign','-days','1','-out','ed-root.pem')
    Invoke-Checked $OpenSsl @('x509','-req','-in','server.csr','-CA','ed-root.pem','-CAkey','ed-root.key',
        '-set_serial','12','-extfile','server.ext','-days','1','-outform','DER','-out','ed-server.der')
    $launch.FilePath = $OpenSsl
    $launch.RedirectStandardOutput = Join-Path $stage 'server.log'
    $launch.RedirectStandardError = Join-Path $stage 'server.err'
    Invoke-Checked $OpenSsl @('x509','-inform','DER','-in','server.der','-out','direct.pem')
    $directSerial = (Invoke-Checked $OpenSsl @('x509','-in','direct.pem','-noout','-serial')).Trim().Split('=')[1]
    ("V",$ocspEnd,"",$directSerial,"unknown","/CN=Windows TLS Fixture" -join [char]9) |
        Set-Content -Encoding ascii cms-ocsp-direct-good.txt
    ("R",$ocspEnd,$ocspNow,$directSerial,"unknown","/CN=Windows TLS Fixture" -join [char]9) |
        Set-Content -Encoding ascii cms-ocsp-direct-revoked.txt
    Write-OcspResponse direct-good root direct root root direct-ocsp-good @('-ndays','1')
    Write-OcspResponse direct-revoked root direct root root direct-ocsp-revoked @('-ndays','1')
    foreach ($mode in 'fixture','signed','good-staple','revoked-staple','missing-staple') {
        $certificate = if ($mode -eq 'signed') { 'ed-server.der' } else { 'server.der' }
        $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
            '-ciphersuites','TLS_CHACHA20_POLY1305_SHA256','-cert',$certificate,'-certform','DER',
            '-key','server-key.der','-keyform','DER')
        if ($mode -eq 'good-staple') {
            $launch.ArgumentList = @($launch.ArgumentList | Where-Object { $_ -ne '-www' }) +
                @('-quiet','-ign_eof','-early_data','-max_early_data','1024','-status_file','direct-ocsp-good.der')
        }
        if ($mode -eq 'revoked-staple') { $launch.ArgumentList += @('-status_file','direct-ocsp-revoked.der') }
        $referenceServer = Start-Process @launch
        Wait-OpenSslListener $referenceServer $port
        $clientMode = if ($mode -eq 'good-staple') { 'keep-staple' } elseif ($mode -like '*-staple') { 'judge-staple' } else { $mode }
        "Windows TLS 1.3 client fixture $mode"
        Invoke-Checked $peer @('verify',"$port",$clientMode)
        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
        $referenceServer.WaitForExit()
    }
    "Windows Bhash client verified RSA-issued and Ed25519-issued Ed25519 leaves on OpenSSL $version"

    Invoke-Checked $OpenSsl @('req','-new','-key','cms-recipient.key','-subj','/CN=server.example.test','-out','tls.csr')
    Invoke-Checked $OpenSsl @('x509','-req','-in','tls.csr','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-set_serial','10','-extfile','server.ext','-sha256','-days','1','-out','tls.pem')
    New-Item -ItemType Directory -Path tls-roots | Out-Null
    $rootHash = (Invoke-Checked $OpenSsl @('x509','-in','cms-sign-ca.pem','-noout','-subject_hash')).Trim()
    Copy-Item cms-sign-ca.pem "tls-roots/$rootHash.0"
    Get-Content cms-sign-issuer.pem,cms-sign-ca.pem | Set-Content -Encoding ascii tls-chain.pem
    $serverArguments = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
        '-ciphersuites','TLS_CHACHA20_POLY1305_SHA256','-cert','tls.pem','-key','cms-recipient.key')
    foreach ($mode in 'bundle','directory','wrong','native','missing') {
        $launch.ArgumentList = $serverArguments
        if ($mode -ne 'missing') { $launch.ArgumentList += @('-cert_chain','tls-chain.pem') }
        $referenceServer = Start-Process @launch
        Wait-OpenSslListener $referenceServer $port
        Invoke-Checked $peer @('verify',"$port",$mode)
        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
        $referenceServer.WaitForExit()
    }
    "Windows TLS 1.3 intermediate CA, CA bundle, hashed directory and system trust rejection passed with $version"

    Get-Content server.ext | ForEach-Object {
        $_ -replace 'DNS:server.example.test','DNS:*.example.test,IP:127.0.0.1,IP:2001:db8::1'
    } | Set-Content -Encoding ascii san.ext
    Invoke-Checked $OpenSsl @('x509','-req','-in','tls.csr','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-set_serial','21','-extfile','san.ext','-sha256','-days','1','-out','san.pem')
    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
        '-ciphersuites','TLS_CHACHA20_POLY1305_SHA256','-cert','san.pem','-key','cms-recipient.key',
        '-cert_chain','tls-chain.pem')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    foreach ($mode in '1-wildcard','4-ipv4','6-ipv6','5-deep-name','2-wrong-ipv4','3-wrong-ipv6') {
        Invoke-Checked $peer @('verify',"$port",$mode)
        "Windows TLS SAN verification passed $mode with OpenSSL"
    }
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()

    $launch.ArgumentList = $serverArguments + @('-cert_chain','tls-chain.pem','-alpn','http/1.1,h2')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    Invoke-Checked $peer @('verify',"$port",'http')
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()
    "Windows ALPN Bhash client to OpenSSL server selected http/1.1 by server preference"

    # Both clients trust only the root, so the server must send the issuing intermediate.
    Invoke-Checked $OpenSsl @('x509','-in','tls.pem','-outform','DER','-out','tls-server.der')
    Invoke-Checked $OpenSsl @('x509','-in','cms-sign-issuer.pem','-outform','DER','-out','tls-issuer.der')
    Invoke-Checked $OpenSsl @('pkcs8','-topk8','-nocrypt','-in','cms-recipient.key','-outform','DER','-out','tls-server-key.der')
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'rsa-reference.port') 'rsa'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'rsa')
    Wait-Success $nativeServer
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'rsa-bhash.port') 'rsa'
    $nativeServer = $listener.Process
    Invoke-Checked $peer @('verify',"$($listener.Port)",'rsa')
    Wait-Success $nativeServer
    "Windows Bhash RSA-2048 TLS 1.3 server passed with OpenSSL and Bhash clients over loopback"

    Get-Content server.ext | ForEach-Object { $_ -replace 'server.example.test','other.example.test' } |
        Set-Content -Encoding ascii sni.ext
    Invoke-Checked $OpenSsl @('x509','-req','-in','tls.csr','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-set_serial','20','-extfile','sni.ext','-sha256','-days','1','-outform','DER','-out','sni-server.der')
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'sni.port') 'xsni'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'xsni')
    Wait-Success $nativeServer
    "Windows SNI OpenSSL clients verified default Ed25519, named RSA and named Ed25519 sites on one listener"

    [IO.File]::WriteAllLines((Join-Path $stage 'client.ext'), @(
        'basicConstraints=critical,CA:FALSE',
        'keyUsage=critical,digitalSignature',
        'extendedKeyUsage=clientAuth'
    ))
    Invoke-Checked $OpenSsl @('x509','-in','root.pem','-outform','DER','-out','root.der')
    Invoke-Checked $OpenSsl @('x509','-in','cms-sign-ca.pem','-outform','DER','-out','tls-root.der')
    Invoke-Checked $OpenSsl @('x509','-inform','DER','-in','sni-server.der','-out','sni-server.pem')
    ("V",$ocspEnd,"","14","unknown","/CN=server.example.test" -join [char]9) |
        Set-Content -Encoding ascii cms-ocsp-sni-good.txt
    Write-OcspResponse sni-good cms-sign-issuer sni-server cms-sign-issuer cms-sign-issuer sni-ocsp-good @('-ndays','1','-sha256')
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'sni-ocsp.port') 'xsni-ocsp'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'xsni-ocsp')
    Wait-Success $nativeServer
    "Windows SNI OCSP staples matched the default and named site DER responses and were omitted without a request"
    # Pair the OpenSSL clean lists with Bhash lists that revoke one chain member.
    Get-Content cms-sign-ca-openssl.crl,cms-sign-issuer-openssl.crl | Set-Content -Encoding ascii client-valid.crl
    Invoke-Checked $pki @('crl','-CA','cms-sign-ca.pem','-CAkey','cms-unlisted.key',
        '-revoke','cms-sign-issuer.pem','-out','revoked-intermediate.crl')
    Get-Content revoked-intermediate.crl,cms-sign-issuer-openssl.crl | Set-Content -Encoding ascii issuer-revoked.crl
    Invoke-Checked $pki @('crl','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-revoke','tls.pem','-out','revoked-server.crl')
    Get-Content cms-sign-ca-openssl.crl,revoked-server.crl | Set-Content -Encoding ascii server-revoked.crl
    # The server certificate has decimal serial 10 (hex 0A).
    ("V",$ocspEnd,"","0A","unknown","/CN=server.example.test" -join [char]9) |
        Set-Content -Encoding ascii cms-ocsp-server-good.txt
    ("R",$ocspEnd,$ocspNow,"0A","unknown","/CN=server.example.test" -join [char]9) |
        Set-Content -Encoding ascii cms-ocsp-server-revoked.txt
    Write-OcspResponse server-good cms-sign-issuer tls cms-sign-issuer cms-sign-issuer server-ocsp-good @('-ndays','1','-sha256')
    Write-OcspResponse server-revoked cms-sign-issuer tls cms-sign-issuer cms-sign-issuer server-ocsp-revoked @('-ndays','1')
    Write-OcspResponse revoked cms-sign-ca cms-sign-issuer cms-sign-ca cms-unlisted tls-ocsp-issuer @('-ndays','1')
    Write-OcspResponse unknown cms-sign-issuer tls cms-sign-issuer cms-sign-issuer server-ocsp-unknown @('-ndays','1')
    Write-OcspResponse server-good cms-sign-issuer tls cms-sign-issuer cms-sign-issuer server-ocsp-badsig @('-ndays','1','-badsig')
    Write-OcspResponse server-good cms-sign-issuer tls cms-sign-issuer cms-sign-issuer server-ocsp-expiry @()
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'direct-staple.port') 'x-staple'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'ocsp')
    Wait-Success $nativeServer
    # The reference client compares the staple with the exact response produced by OpenSSL.
    $reserve = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $reserve.Start()
    $ocspPort = $reserve.LocalEndpoint.Port
    $reserve.Stop()
    $aiaExtensions = @(Get-Content server.ext) + @(
        "authorityInfoAccess=caIssuers;URI:http://127.0.0.1/issuer,OCSP;URI:http://127.0.0.1:$ocspPort/"
    )
    [IO.File]::WriteAllLines((Join-Path $stage 'aia-server.ext'), $aiaExtensions)
    Invoke-Checked $OpenSsl @('x509','-req','-in','server.csr','-CA','root.pem','-CAkey','root.key',
        '-set_serial',"0x$directSerial",'-extfile','aia-server.ext','-sha256','-days','1','-outform','DER','-out','aia-server.der')
    $ocspLaunch = @{
        FilePath = $OpenSsl; WorkingDirectory = $stage; WindowStyle = 'Hidden'; PassThru = $true
        ArgumentList = @('ocsp','-port',"$ocspPort",'-index','cms-ocsp-direct-good.txt','-CA','root.pem',
            '-rsigner','root.pem','-rkey','root.key','-rmd','sha256','-ndays','1','-nrequest','1',
            '-respout','direct-ocsp-good.der')
        RedirectStandardOutput = Join-Path $stage 'ocsp.log'
        RedirectStandardError = Join-Path $stage 'ocsp.err'
    }
    $ocspServer = Start-Process @ocspLaunch
    # A TCP readiness probe would consume the single responder request.
    for ($i = 0; $i -lt 100 -and !$ocspServer.HasExited; $i++) {
        if ((Get-Content -LiteralPath $ocspLaunch.RedirectStandardError -Raw) -match 'waiting for OCSP') { break }
        Start-Sleep -Milliseconds 25
    }
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'fetched-staple.port') 'x-auto'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'ocsp')
    Wait-Success $nativeServer
    Wait-Success $ocspServer
    "Windows AIA OCSP discovery, automatic fetch and cached 0-RTT passed with $version"
    # Use the OpenSSL reference driver as a TLS 1.3 responder for the signed OCSP fixture.
    $reserve = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $reserve.Start()
    $httpsPort = $reserve.LocalEndpoint.Port
    $reserve.Stop()
    $httpsExtensions = @(Get-Content server.ext | Where-Object { $_ -notlike 'subjectAltName=*' }) +
        @('subjectAltName=DNS:localhost')
    [IO.File]::WriteAllLines((Join-Path $stage 'https-responder.ext'), $httpsExtensions)
    Invoke-Checked $OpenSsl @('x509','-req','-in','tls.csr','-CA','root.pem','-CAkey','root.key',
        '-set_serial','98','-extfile','https-responder.ext','-sha256','-days','1','-out','https-responder.pem')
    $httpsAia = @(Get-Content server.ext) + @("authorityInfoAccess=OCSP;URI:https://localhost:$httpsPort/status")
    [IO.File]::WriteAllLines((Join-Path $stage 'https-server.ext'), $httpsAia)
    Invoke-Checked $OpenSsl @('x509','-req','-in','server.csr','-CA','root.pem','-CAkey','root.key',
        '-set_serial',"0x$directSerial",'-extfile','https-server.ext','-sha256','-days','1','-outform','DER','-out','https-server.der')
    $ocspServer = Start-Process -FilePath $reference -WorkingDirectory $stage -WindowStyle Hidden -PassThru -ArgumentList @($cryptoDll,$sslDll.FullName,"$httpsPort",'https')
    Start-Sleep -Milliseconds 300
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'https-staple.port') 'x-https'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'ocsp')
    Wait-Success $nativeServer
    Wait-Success $ocspServer
    "Windows HTTPS AIA OCSP fetch, certificate verification and cached 0-RTT passed with $version"
    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'chain-staple.port') 'r-staple'
    $nativeServer = $listener.Process
    Invoke-Checked $peer @('verify',"$($listener.Port)",'qualified-chain')
    Wait-Success $nativeServer
    "Windows TLS 1.3 OCSP stapling and 0-RTT passed in both directions with $version and stapling passed with Bhash peers"
    $crlCases = @('leaf-revoked','issuer-revoked','zero-root-crl','valid-crl')
    $ocspCases = @('ocsp-revoked','ocsp-issuer','ocsp-unknown','ocsp-missing','ocsp-badsig',
        'ocsp-expiry','ocsp-good','ocsp-combined')
    # Both listeners accept another connection after a fatal alert. Finish with a clean chain.
    foreach ($check in 'CRL','OCSP') {
        $cases = if ($check -eq 'CRL') { $crlCases } else { $ocspCases }
        $launch.ArgumentList = $serverArguments + @('-cert_chain','tls-chain.pem')
        $referenceServer = Start-Process @launch
        Wait-OpenSslListener $referenceServer $port
        foreach ($case in $cases) {
            Invoke-Checked $peer @('verify',"$port",$case)
        }
        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
        $referenceServer.WaitForExit()
        # Each listener exits after its first successful handshake.
        foreach ($case in $cases) {
            if (!$nativeServer -or $nativeServer.HasExited) {
                $listener = Start-BhashListener $peer $stage (Join-Path $stage "server-$case.port") 'rsa'
                $nativeServer = $listener.Process
            }
            Invoke-Checked $peer @('verify',"$($listener.Port)","peer-$case")
            if ($case -in 'valid-crl','ocsp-good','ocsp-combined') { Wait-Success $nativeServer }
        }
        "Windows Bhash TLS 1.3 client $check checks passed with Bhash and $version servers"
    }
    foreach ($algorithm in 'RSA','Ed25519') {
        if ($algorithm -eq 'RSA') {
            Invoke-Checked $pki @('genrsa','-out','client.key','2048')
            $serial = '11'
        } else {
            Invoke-Checked $OpenSsl @('genpkey','-algorithm','ED25519','-out','client.key')
            $serial = '12'
        }
        Invoke-Checked $OpenSsl @('req','-new','-key','client.key','-subj','/CN=Windows mTLS Client',
            '-out','client.csr')
        Invoke-Checked $OpenSsl @('x509','-req','-in','client.csr','-CA','root.pem','-CAkey','root.key',
            '-CAserial','root.srl','-extfile','client.ext','-sha256','-days','1','-out','client.pem')
        # Trust only the root on the server. The Bhash client must supply the intermediate.
        Invoke-Checked $OpenSsl @('x509','-req','-in','client.csr','-CA','cms-sign-issuer.pem',
            '-CAkey','cms-sign-issuer.key','-set_serial',$serial,'-extfile','client.ext','-sha256','-days','1',
            '-outform','DER','-out','tls-client.der')
        Invoke-Checked $OpenSsl @('x509','-in','tls-client.der','-inform','DER','-out','tls-client.pem')
        Get-Content tls-client.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii client-chain.pem
        Invoke-Checked $OpenSsl @('pkcs8','-topk8','-nocrypt','-in','client.key','-outform','DER','-out','tls-client-key.der')
        Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','tls-client.sha256','tls-client.der')
        $launch.ArgumentList = $serverArguments + @('-cert_chain','tls-chain.pem','-Verify','3',
            '-verify_return_error','-CAfile','cms-sign-ca.pem')
        $referenceServer = Start-Process @launch
        Wait-OpenSslListener $referenceServer $port
        Invoke-Checked $peer @('verify',"$port",'auth')
        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
        $referenceServer.WaitForExit()
        "Windows Bhash TLS 1.3 client authenticated using $algorithm with its intermediate and resumed with the same identity on $version"
        Invoke-Checked $OpenSsl @('pkcs8','-topk8','-nocrypt','-in','client.key','-outform','DER','-out','client-key.der')
        Invoke-Checked $OpenSsl @('x509','-in','client.pem','-outform','DER','-out','client.der')
        Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','client.sha256','client.der')
        if ($algorithm -eq 'RSA') {
            Invoke-Checked $pki @('crl','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
                '-revoke','tls-client.pem','-out','revoked-client.crl')
        } else {
            # The standalone Bhash CA command reads RSA leaves. Use an OpenSSL
            # issuer database for the Ed25519 leaf with the same RSA issuer.
            New-Item -ItemType File -Path tls-crl-index.txt | Out-Null
            @('[ca]','default_ca = issuer','[issuer]','database = tls-crl-index.txt',
                'certificate = cms-sign-issuer.pem','private_key = cms-sign-issuer.key',
                'default_md = sha256','default_crl_days = 1') | Set-Content -Encoding ascii tls-crl.cnf
            Invoke-Checked $OpenSsl @('ca','-config','tls-crl.cnf','-revoke','tls-client.pem')
            Invoke-Checked $OpenSsl @('ca','-config','tls-crl.cnf','-gencrl','-out','revoked-client.crl')
        }
        Get-Content cms-sign-ca-openssl.crl,revoked-client.crl | Set-Content -Encoding ascii client-revoked.crl
        Invoke-Checked $OpenSsl @('verify','-purpose','sslclient','-CAfile','cms-sign-ca.pem',
            '-untrusted','cms-sign-issuer.pem','-crl_check_all','-CRLfile','client-valid.crl','tls-client.pem')
        # The OpenSSL responder index uses even-length hexadecimal serials.
        $serialHex = '{0:X2}' -f [int]$serial
        ("V",$ocspEnd,"",$serialHex,"unknown","/CN=Windows mTLS Client" -join [char]9) |
            Set-Content -Encoding ascii cms-ocsp-tls-good.txt
        ("R",$ocspEnd,$ocspNow,$serialHex,"unknown","/CN=Windows mTLS Client" -join [char]9) |
            Set-Content -Encoding ascii cms-ocsp-tls-revoked.txt
        Write-OcspResponse tls-good cms-sign-issuer tls-client cms-ocsp cms-ocsp tls-ocsp-good @('-ndays','1','-sha256','-resp_key_id')
        Write-OcspResponse tls-revoked cms-sign-issuer tls-client cms-sign-issuer cms-sign-issuer tls-ocsp-revoked @('-ndays','1')
        Write-OcspResponse unknown cms-sign-issuer tls-client cms-sign-issuer cms-sign-issuer tls-ocsp-unknown @('-ndays','1')
        Write-OcspResponse tls-good cms-sign-issuer tls-client cms-sign-issuer cms-sign-issuer tls-ocsp-badsig @('-ndays','1','-badsig')
        Write-OcspResponse tls-good cms-sign-issuer tls-client cms-sign-issuer cms-sign-issuer tls-ocsp-expiry @()
        $profiles = @('mtls','chain','bundle','directory','hybrid','system','valid-crl','leaf-revoked','issuer-revoked','no-root-crl',
            'ocsp-good','ocsp-combined','ocsp-revoked','ocsp-issuer','ocsp-unknown','ocsp-missing','ocsp-badsig','ocsp-expiry')
        foreach ($profile in $profiles) {
            $listener = Start-BhashListener $peer $stage (Join-Path $stage "$profile-$algorithm.port") $profile
            $nativeServer = $listener.Process
            "Testing $algorithm $profile with the OpenSSL client"
            $revoked = $profile -in 'leaf-revoked','issuer-revoked','ocsp-revoked','ocsp-issuer'
            $reject = $revoked -or $profile -in 'system','no-root-crl','ocsp-unknown','ocsp-missing','ocsp-badsig','ocsp-expiry'
            $referenceMode = if ($revoked) { 'verify-revoked' } elseif ($reject) { 'system' } elseif ($profile -eq 'mtls') { 'mtls' } else { 'chain' }
            Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",$referenceMode)
            Wait-Success $nativeServer

            $listener = Start-BhashListener $peer $stage (Join-Path $stage "peer-$profile-$algorithm.port") $profile
            $nativeServer = $listener.Process
            $mode = if ($profile -eq 'mtls') { 'user-cert' } elseif ($reject) { 'trust-rejection' } else { 'chain' }
            Invoke-Checked $peer @('verify',"$($listener.Port)",$mode)
            Wait-Success $nativeServer
            if ($reject) {
                "Windows Bhash server rejected $algorithm client authentication using $profile with Bhash and $version"
            } else {
                "Windows Bhash server verified $algorithm client authentication and fingerprints using $profile with Bhash and $version"
            }
        }
    }

    # Reuse the intermediate and root, issuing fresh P-256 identities for both endpoints.
    foreach ($side in 'server','client') {
        $serial = if ($side -eq 'server') { '21' } else { '22' }
        Invoke-Checked $OpenSsl @('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:prime256v1',
            '-out',"$side.key")
        Invoke-Checked $OpenSsl @('req','-new','-key',"$side.key",'-subj',"/CN=Windows P-256 $side",
            '-out',"$side.csr")
        Invoke-Checked $OpenSsl @('x509','-req','-in',"$side.csr",'-CA','cms-sign-issuer.pem',
            '-CAkey','cms-sign-issuer.key','-set_serial',$serial,'-extfile',"$side.ext",'-sha256','-days','1',
            '-out',"tls-$side.pem")
        Invoke-Checked $OpenSsl @('x509','-in',"tls-$side.pem",'-outform','DER','-out',"tls-$side.der")
        Invoke-Checked $OpenSsl @('pkcs8','-topk8','-nocrypt','-in',"$side.key",'-outform','DER',
            '-out',"tls-$side-key.der")
    }
    Get-Content tls-client.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii client-chain.pem
    $compat = Join-Path $output 'compat.exe'
    Get-Content tls-server.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii compat-chain.pem
    Copy-Item server.key compat-key.pem
    Copy-Item cms-sign-ca.pem compat-ca.pem
    Copy-Item cms-sign-ca2.pem compat-other.pem
    Copy-Item client-chain.pem compat-client.pem
    Copy-Item client.key compat-client.key
    Get-Content sni-server.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii compat-site.pem
    Copy-Item cms-recipient.key compat-site.key
    Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','compat-site.sha256','sni-server.der')
    Get-Content server.ext | ForEach-Object {
        $_ -replace 'DNS:server.example.test','DNS:*.api.example.test,DNS:192.0.2.7,IP:127.0.0.1,IP:2001:db8::1'
    } | Set-Content -Encoding ascii compat-san.ext
    Invoke-Checked $OpenSsl @('x509','-req','-in','tls.csr','-CA','cms-sign-issuer.pem','-CAkey','cms-sign-issuer.key',
        '-set_serial','34','-extfile','compat-san.ext','-sha256','-days','1','-out','compat-san.pem')
    Invoke-Checked $OpenSsl @('x509','-in','compat-san.pem','-outform','DER','-out','compat-san.der')
    Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','compat-san.sha256','compat-san.der')
    Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','compat-client.sha256','tls-client.der')
    Copy-Item tls-server.der compat-leaf.der
    Copy-Item sni-server.der compat-site.der
    Invoke-Checked $OpenSsl @('x509','-in','cms-sign-issuer.pem','-outform','DER','-out','compat-issuer.der')
    Copy-Item sni-ocsp-good.der compat-site.der.ocsp
    Copy-Item cms-ocsp-root.der compat-issuer.der.ocsp
    Copy-Item cms-sign-ca-openssl.crl compat-root.crl
    Copy-Item cms-sign-issuer-openssl.crl compat-issuer.crl
    foreach ($side in 'server','client') {
        $serial = (Invoke-Checked $OpenSsl @('x509','-in',"tls-$side.pem",'-noout','-serial')).Trim().Split('=')[1]
        ("V",$ocspEnd,"",$serial,"unknown","/CN=Windows P-256 $side" -join [char]9) |
            Set-Content -Encoding ascii cms-ocsp-compat-good.txt
        ("R",$ocspEnd,$ocspNow,$serial,"unknown","/CN=Windows P-256 $side" -join [char]9) |
            Set-Content -Encoding ascii cms-ocsp-compat-revoked.txt
        foreach ($state in 'good','revoked') {
            $outputName = if ($state -eq 'good') { "compat-$side" } else { "compat-$side-revoked" }
            Write-OcspResponse "compat-$state" cms-sign-issuer "tls-$side" cms-sign-issuer cms-sign-issuer $outputName @('-ndays','1')
            Copy-Item "$outputName.der" "$outputName.der.ocsp"
        }
        [IO.File]::WriteAllText((Join-Path $stage 'compat-index.txt'), '')
        @('[ca]','default_ca = issuer','[issuer]','database = compat-index.txt',
            'certificate = cms-sign-issuer.pem','private_key = cms-sign-issuer.key',
            'default_md = sha256','default_crl_days = 1') | Set-Content -Encoding ascii compat-crl.cnf
        Invoke-Checked $OpenSsl @('ca','-config','compat-crl.cnf','-revoke',"tls-$side.pem")
        $crl = if ($side -eq 'server') { 'compat-server-revoked.crl' } else { 'compat-revoked.crl' }
        Invoke-Checked $OpenSsl @('ca','-config','compat-crl.cnf','-gencrl','-out',$crl)
    }
    foreach ($digest in 'sha256','sha384','sha512') {
        Invoke-Checked $OpenSsl @('dgst',"-$digest",'-binary','-out',"compat.$digest",'compat-leaf.der')
    }
    foreach ($level in '44','65','87') {
        $profileName = "mldsa$level"
        foreach ($role in 'issuer','server','client') {
            Invoke-Checked $OpenSsl @('genpkey','-algorithm',"ML-DSA-$level",'-out',"$profileName-$role.key")
            Invoke-Checked $OpenSsl @('req','-new','-key',"$profileName-$role.key",'-subj',"/CN=$profileName-$role",'-out',"$profileName-$role.csr")
        }
        Invoke-Checked $OpenSsl @('x509','-req','-in',"$profileName-issuer.csr",'-CA','cms-sign-ca.pem','-CAkey','cms-unlisted.key',
            '-days','1','-sha256','-set_serial',"$level",'-extfile','cms-sign-issuer.ext','-out',"$profileName-issuer.pem")
        Invoke-Checked $OpenSsl @('x509','-in',"$profileName-issuer.pem",'-outform','DER','-out',"$profileName-issuer.der")
        foreach ($role in 'server','client') {
            Invoke-Checked $OpenSsl @('x509','-req','-in',"$profileName-$role.csr",'-CA',"$profileName-issuer.pem",'-CAkey',"$profileName-issuer.key",
                '-days','1','-extfile',"$role.ext",'-out',"$profileName-$role.pem")
            Get-Content "$profileName-$role.pem","$profileName-issuer.pem" | Set-Content -Encoding ascii "$profileName-$role-chain.pem"
            Invoke-Checked $OpenSsl @('x509','-in',"$profileName-$role.pem",'-outform','DER','-out',"$profileName-$role.der")
            Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out',"$profileName-$role.sha256","$profileName-$role.der")
        }
    }
    Invoke-Checked $compat @()
    foreach ($scenario in 'key-controls','post-auth') {
        foreach ($suite in 'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256') {
            foreach ($server in $controls,$controlsReference) {
                $client = if ($server -eq $controls) { $controlsReference } else { $controls }
                $portFile = Join-Path $stage "$([IO.Path]::GetFileNameWithoutExtension($server))-$suite-$scenario.port"
                $nativeServer = Start-Process -FilePath $server -ArgumentList @('0',$suite,$scenario) -WorkingDirectory $stage `
                    -WindowStyle Hidden -PassThru -RedirectStandardOutput $portFile -RedirectStandardError (Join-Path $stage 'controls.err')
                try {
                    $port = 0
                    for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
                        if ((Get-Content -LiteralPath $portFile -First 1) -match '^(\d+)$') {
                            $port = [int]$Matches[1]
                            break
                        }
                        Start-Sleep -Milliseconds 25
                    }
                    Assert-Condition ($port -gt 0) "TLS controls listener failed. $(Get-Content controls.err)"
                    Invoke-Checked $client @("$port",$suite,$scenario)
                    Wait-Success $nativeServer
                    Get-Content $portFile
                } finally {
                    if (!$nativeServer.HasExited) { $nativeServer.Kill() }
                    Get-Content controls.err
                }
            }
        }
    }
    $dtls = Join-Path $output 'dtls12.exe'
    Invoke-Checked $dtls @()
    $dtlsCompat = Join-Path $output 'dtls-compat.exe'
    Invoke-Checked $dtlsCompat @()
    Invoke-Checked $quic @()
    Invoke-Checked $quicCompatReference @()
    Invoke-Checked $quicCompat @()
    Invoke-Checked $quicTlsReference @()
    $portPath = Join-Path $stage 'quic-relay-port'
    $relayClient = $null
    $relay = Start-BhashListener $quicCompat $stage $portPath 'relay' @('X25519')
    try {
        $relayClient = Start-Process -FilePath $quicCompatReference -WorkingDirectory $stage -WindowStyle Hidden `
            -ArgumentList @('rebind',"$($relay.Port)") -PassThru -RedirectStandardError (Join-Path $stage 'rebind.err')
        Assert-Condition ($relayClient.WaitForExit(20000) -and $relayClient.ExitCode -eq 0) `
            "OpenSSL rebinding client failed. $(Get-Content rebind.err) $(Get-Content "$portPath.err")"
        Assert-Condition ($relay.Process.WaitForExit(10000) -and $relay.Process.ExitCode -eq 0) `
            "QUIC rebinding failed. $(Get-Content "$portPath.err")"
        Get-Content $portPath
    } finally {
        if ($relayClient -and !$relayClient.HasExited) { $relayClient.Kill() }
        if (!$relay.Process.HasExited) { $relay.Process.Kill() }
    }
    [IO.File]::WriteAllText((Join-Path $stage 'dtls-input'), "openssl-dtls`n")
    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3',
        '-ciphersuites','TLS_AES_128_GCM_SHA256','-cert','tls-server.pem','-key','server.key',
        '-cert_chain','tls-chain.pem','-alpn','http/1.1','-Verify','2','-verify_return_error','-CAfile','compat-ca.pem')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    Invoke-Checked $compat @("$port")
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()
    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3',
        '-ciphersuites','TLS_AES_128_GCM_SHA256','-cert','compat-san.pem','-key','compat-site.key',
        '-cert_chain','tls-chain.pem','-alpn','http/1.1')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    Invoke-Checked $compat @("$port",'san')
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()
    foreach ($protocol in 'tls1_3','tls1_2') {
        $clientMode = 'ocsp'
        $suiteOptions = @('-ciphersuites','TLS_AES_128_GCM_SHA256')
        if ($protocol -eq 'tls1_2') {
            $clientMode = 'ocsp12'
            $suiteOptions = @('-cipher','ECDHE-ECDSA-AES128-GCM-SHA256','-groups','X25519:P-256')
        }
        foreach ($mode in 'good','absent','revoked','wrong') {
            $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www',"-$protocol",
                '-cert','tls-server.pem','-key','server.key',
                '-cert_chain','tls-chain.pem','-alpn','http/1.1') + $suiteOptions
            if ($mode -eq 'good') { $launch.ArgumentList += @('-status_file','compat-server.der.ocsp') }
            if ($mode -eq 'revoked') { $launch.ArgumentList += @('-status_file','compat-server-revoked.der.ocsp') }
            if ($mode -eq 'wrong') { $launch.ArgumentList += @('-status_file','compat-site.der.ocsp') }
            $referenceServer = Start-Process @launch
            Wait-OpenSslListener $referenceServer $port
            Invoke-Checked $compat @("$port",$clientMode,$mode)
            if (!$referenceServer.HasExited) { $referenceServer.Kill() }
            $referenceServer.WaitForExit()
        }
    }
    foreach ($profile in 'MLKEM512','MLKEM768','MLKEM1024','hybrid','p256hybrid','p384hybrid') {
        $group = switch ($profile) {
            'hybrid' { 'X25519MLKEM768' }
            'p256hybrid' { 'SecP256r1MLKEM768' }
            'p384hybrid' { 'SecP384r1MLKEM1024' }
            default { $profile }
        }
        foreach ($suite in 'TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384') {
            foreach ($mode in 'default','alpn') {
                foreach ($driver in @("", "ssl-")) {
                    $prefix = "${driver}$suite-$mode-"
                    $peerArgs = @($suite)
                    $alpnOptions = @()
                    if ($mode -eq 'alpn') {
                        $peerArgs += 'alpn'
                        $alpnOptions = @('-alpn','http/1.1')
                    }
                    $sessionOptions = @('-tls1_3','-groups',$group,'-ciphersuites',$suite) + $alpnOptions
                    # Wait-OpenSslListener uses a TCP probe before the three TLS connections.
                    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-cert','tls-server.pem',
                        '-key','server.key','-cert_chain','tls-chain.pem') + $sessionOptions
                    $referenceServer = Start-Process @launch
                    try {
                        Wait-OpenSslListener $referenceServer $port
                        Invoke-Checked $compat (@("$port","${driver}session-$group") + $peerArgs)
                    } finally {
                        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                        $referenceServer.WaitForExit()
                    }
                    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-cert','tls-server.pem',
                        '-key','server.key','-cert_chain','tls-chain.pem','-early_data','-max_early_data','1024',
                        '-num_tickets','1','-quiet','-ign_eof') + $sessionOptions
                    $referenceServer = Start-Process @launch
                    try {
                        Wait-OpenSslListener $referenceServer $port
                        Invoke-Checked $compat (@("$port","${driver}early-$group") + $peerArgs)
                    } finally {
                        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                        $referenceServer.WaitForExit()
                    }
                    Assert-Condition (Select-String -Quiet -Path $launch.RedirectStandardOutput -Pattern 'bhash-early') `
                        "OpenSSL did not receive the $group early payload."
                    [IO.File]::WriteAllText((Join-Path $stage "$group-early.bin"), 'openssl-early')
                    $portPath = Join-Path $stage "${prefix}$group-session-port"
                    $native = Start-BhashListener $compat $stage $portPath "${driver}session-$group" $peerArgs
                    try {
                        foreach ($round in 0,1,2,3) {
                            $sessionInput = @()
                            $expected = 'New'
                            if ($round -gt 0) {
                                $sessionInput = @('-sess_in',"${prefix}$group-$($round-1).session")
                                $expected = 'Reused'
                            }
                            if ($round -in 1,2) { $sessionInput += @('-early_data',"$group-early.bin") }
                            if ($round -eq 3) {
                                $sessionOptions = @('-tls1_3','-groups','X25519','-ciphersuites',$suite) + $alpnOptions
                                $expected = 'New'
                            }
                            $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @sessionOptions `
                                -verify_return_error -CAfile compat-ca.pem -servername server.example.test -verify_hostname server.example.test `
                                -ign_eof @sessionInput -sess_out "${prefix}$group-$round.session" 2>"${prefix}$group-session.err"
                            Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match "$expected, TLSv1.3" -and
                                ($reply -join "`n") -match 'Bhash ML-KEM session' -and (Test-Path "${prefix}$group-$round.session")) `
                                "$group session $round failed. $(Get-Content "${prefix}$group-session.err")"
                            if ($mode -eq 'alpn') {
                                Assert-Condition (($reply -join "`n") -match 'ALPN protocol: http/1.1') "Unexpected $group ALPN."
                            }
                            if ($round -in 1,2) {
                                $decision = if ($round -eq 1) { 'accepted' } else { 'rejected' }
                                Assert-Condition (($reply -join "`n") -match "Early data was $decision") "Unexpected $group early data status."
                            }
                        }
                        Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) "$group session server failed."
                        Get-Content $portPath
                    } finally {
                        if (!$native.Process.HasExited) { $native.Process.Kill() }
                    }
                }
            }
        }
        $modes = @($profile,"retry-$group","prefs-$group","multi-$group")
        if ($profile -eq 'MLKEM512') { $modes += @('prefs-X25519','multi-X25519') }
        if ($profile -eq 'MLKEM768') { $modes += 'tuple' }
        if ($group -eq 'X25519MLKEM768') { $modes += @("preset-$group",'preset-X25519') }
        foreach ($mode in $modes) {
            $selected = if ($mode -like '*-X25519') { 'X25519' } else { $group }
            $kemOptions = @('-tls1_3','-alpn','http/1.1','-ciphersuites','TLS_AES_128_GCM_SHA256')
            $clientGroups = $selected
            $serverTrace = @()
            $clientTrace = @()
            if ($mode -like 'retry-*' -or $mode -like 'prefs-*') {
                $clientGroups = if ($selected -eq 'X25519') { '*MLKEM512:X25519' } else { "*X25519:$selected" }
            } elseif ($mode -like 'multi-*') {
                $clientGroups = if ($selected -eq 'X25519') { '*MLKEM512:*X25519' } else { "*X25519:*$selected" }
            } elseif ($mode -like 'preset-*') {
                $clientGroups = 'DEFAULT'
            } elseif ($mode -eq 'tuple') {
                $clientGroups = 'MLKEM1024:*X25519:*MLKEM768'
            }
            if ($mode -ne $profile) {
                $serverTrace = @('-msg','-msgfile',"$mode-server.msg")
                $clientTrace = @('-msg','-msgfile',"$mode-client.msg")
            }
            $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-cert','tls-server.pem',
                '-key','server.key','-cert_chain','tls-chain.pem') + $kemOptions + @('-groups',$selected) + $serverTrace
            $referenceServer = Start-Process @launch
            try {
                Wait-OpenSslListener $referenceServer $port
                Invoke-Checked $compat @("$port",$mode)
            } finally {
                if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                $referenceServer.WaitForExit()
            }
            $portPath = Join-Path $stage "$mode-port"
            $native = Start-BhashListener $compat $stage $portPath $mode
            try {
                $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @kemOptions -groups $clientGroups @clientTrace `
                    -verify_return_error -CAfile compat-ca.pem -servername server.example.test `
                    -verify_hostname server.example.test -quiet 2>"$mode-client.err"
                Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'OpenSSL compatibility') `
                    "$group server failed. $(Get-Content "$mode-client.err")"
                Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) "$group server failed."
                Get-Content $portPath
            } finally {
                if (!$native.Process.HasExited) { $native.Process.Kill() }
            }
            if ($mode -ne $profile) {
                $expectRetry = $mode -like 'retry-*' -or $mode -like 'prefs-*'
                foreach ($traceRole in 'server','client') {
                    $traceFile = "$mode-$traceRole.msg"
                    Assert-Condition (Select-String -Quiet -Path $traceFile -Pattern 'ServerHello') "Missing ServerHello for $selected."
                    if ($mode -like 'preset-*') {
                        # OpenSSL reports the handshake length in hexadecimal. Require at least 1280 bytes.
                        $largeHello = Select-String -Quiet -Path $traceFile -Pattern 'Handshake \[length 0[5-9a-f][0-9a-f]{2}\], ClientHello'
                        Assert-Condition $largeHello "Missing large ClientHello for $selected on the OpenSSL $traceRole."
                    }
                    $sawRetry = Select-String -Quiet -Path $traceFile -Pattern 'cf 21 ad 74 e5 9a 61 11'
                    Assert-Condition ($sawRetry -eq $expectRetry) "Unexpected retry result for $selected on the OpenSSL $traceRole."
                }
            }
        }
    }
    foreach ($level in '44','65','87') {
        $profileName = "mldsa$level"
        $mldsa = @('-tls1_3','-groups','X25519','-alpn','http/1.1','-ciphersuites','TLS_AES_128_GCM_SHA256')
        $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-cert',"$profileName-server.pem",
            '-key',"$profileName-server.key",'-cert_chain',"$profileName-issuer.pem",'-Verify','2','-verify_return_error','-CAfile','compat-ca.pem') + $mldsa
        $referenceServer = Start-Process @launch
        try {
            Wait-OpenSslListener $referenceServer $port
            Invoke-Checked $compat @("$port",$profileName)
        } finally {
            if (!$referenceServer.HasExited) { $referenceServer.Kill() }
            $referenceServer.WaitForExit()
        }
        $portPath = Join-Path $stage "$profileName-port"
        $native = Start-BhashListener $compat $stage $portPath $profileName
        try {
            $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @mldsa `
                -verify_return_error -CAfile compat-ca.pem -servername server.example.test `
                -cert "$profileName-client.pem" -cert_chain "$profileName-issuer.pem" -key "$profileName-client.key" -verify_hostname server.example.test -quiet 2>"$profileName-client.err"
            Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'OpenSSL compatibility') `
                "ML-DSA-$level server failed. $(Get-Content "$profileName-client.err")"
            Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) "ML-DSA-$level server failed."
            Get-Content $portPath
        } finally {
            if (!$native.Process.HasExited) { $native.Process.Kill() }
        }
    }
    Invoke-Checked $OpenSsl @('req','-new','-newkey','rsa:2048','-noenc','-subj','/CN=TLS12-RSA-Client',
        '-keyout','compat-rsa-client.key','-out','compat-rsa-client.csr')
    Invoke-Checked $OpenSsl @('x509','-req','-in','compat-rsa-client.csr','-CA','cms-sign-issuer.pem',
        '-CAkey','cms-sign-issuer.key','-set_serial','31','-days','1','-sha256','-extfile','client.ext',
        '-out','compat-rsa-client-leaf.pem')
    Get-Content compat-rsa-client-leaf.pem,cms-sign-issuer.pem | Set-Content -Encoding ascii compat-rsa-client.pem
    Invoke-Checked $OpenSsl @('x509','-in','compat-rsa-client-leaf.pem','-outform','DER','-out','compat-rsa-client.der')
    Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','compat-rsa-client.sha256','compat-rsa-client.der')

    $portPath = Join-Path $stage 'tls-range-port'
    $native = Start-BhashListener $compat $stage $portPath 'range'
    try {
        $address = "127.0.0.1:$($native.Port)"
        foreach ($version in 'tls1_2','tls1_1','tls1_3','both') {
            if ($version -eq 'tls1_1') {
                & $OpenSsl s_client -connect $address -tls1_1 -cipher 'ALL:@SECLEVEL=0' 2>tls-range.err
                Assert-Condition ($LASTEXITCODE -ne 0 -and (Get-Content tls-range.err -Raw) -match 'alert protocol version') `
                    "Expected protocol_version alert. $(Get-Content tls-range.err)"
                continue
            }
            $options = @('-min_protocol','TLSv1.2','-max_protocol','TLSv1.3')
            if ($version -ne 'both') { $options = @("-$version") }
            $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect $address @options `
                -cipher ECDHE-ECDSA-CHACHA20-POLY1305 -ciphersuites TLS_AES_128_GCM_SHA256 `
                -groups X25519:P-256 -alpn http/1.1 -servername server.example.test `
                -verify_hostname server.example.test -verify_return_error -CAfile compat-ca.pem -quiet 2>tls-range.err
            Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'OpenSSL compatibility') `
                "TLS version range $version failed. $(Get-Content tls-range.err)"
        }
        Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) 'TLS version range server failed.'
        Get-Content $portPath
    } finally {
        if (!$native.Process.HasExited) { $native.Process.Kill() }
    }
    foreach ($profile in 'ec','rsa','ec256','rsa256','ecchacha','rsachacha',
                         'mtls-ec','mtls-rsa','mtls-ec256','mtls-rsa256','mtls-ecchacha','mtls-rsachacha',
                         'ec-p256','rsa-p256','ec256-p256','rsa256-p256','ecchacha-p256','rsachacha-p256',
                         'mtls-ec-p256','mtls-rsa-p256') {
        $group = 'X25519'
        $peerGroups = 'X25519:P-256'
        if ($profile -like '*-p256') {
            $group = 'P-256'
            $peerGroups = 'P-256'
            $profile = $profile.Substring(0, $profile.Length - 5)
        }
        $driver = 'tls12'
        $keyProfile = $profile
        $request = @()
        $clientIdentity = @()
        if ($profile -like 'mtls-*') {
            $driver = 'tls12-mtls'
            $keyProfile = $profile.Substring(5)
            $request = @('-Verify','2','-verify_return_error','-CAfile','compat-ca.pem')
            $clientIdentity = @('-cert','tls-client.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-client.key')
            if ($keyProfile -like 'rsa*') {
                $request += @('-client_sigalgs','rsa_pkcs1_sha256')
                $clientIdentity = @('-cert','compat-rsa-client-leaf.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-rsa-client.key')
            }
        }
        $suite = 'ECDHE-ECDSA-AES128-GCM-SHA256'
        $site = 'server.example.test'
        $identity = @('-cert','tls-server.pem','-key','server.key')
        if ($profile -like 'rsa*') {
            $suite = 'ECDHE-RSA-AES128-GCM-SHA256'
            $site = 'other.example.test'
            $identity = @('-cert','sni-server.pem','-key','cms-recipient.key')
        }
        if ($profile -like '*256') { $suite = $suite.Replace('AES128-GCM-SHA256','AES256-GCM-SHA384') }
        if ($profile -like '*chacha') { $suite = $suite.Replace('AES128-GCM-SHA256','CHACHA20-POLY1305') }
        $options = @('-tls1_2','-cipher',$suite,'-groups',$peerGroups,'-alpn','http/1.1')
        $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-cert_chain','tls-chain.pem') +
            $options + $identity + $request
        $referenceServer = Start-Process @launch
        try {
            Wait-OpenSslListener $referenceServer $port
            Invoke-Checked $compat @("$port",$driver,$keyProfile,$group)
        } finally {
            if (!$referenceServer.HasExited) { $referenceServer.Kill() }
            $referenceServer.WaitForExit()
        }
        $portPath = Join-Path $stage "tls12-$group-$profile-port"
        $native = Start-BhashListener $compat $stage $portPath "$driver $keyProfile $group"
        try {
            $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @options @clientIdentity `
                -verify_return_error -CAfile compat-ca.pem -servername $site -verify_hostname $site -quiet 2>tls12.err
            Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'OpenSSL compatibility') `
                "TLS 1.2 $profile server failed. $(Get-Content tls12.err)"
            Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) 'TLS 1.2 server failed.'
            Get-Content $portPath
        } finally {
            if (!$native.Process.HasExited) { $native.Process.Kill() }
        }
        if ($driver -eq 'tls12-mtls') { continue }

        foreach ($resumption in 'session','ticket') {
            $ticketOptions = @()
            if ($resumption -eq 'session') { $ticketOptions = @('-no_ticket') }
            $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-cert_chain','tls-chain.pem') +
                $options + $identity + $ticketOptions
            $referenceServer = Start-Process @launch
            try {
                Wait-OpenSslListener $referenceServer $port
                Invoke-Checked $compat @("$port","tls12-$resumption",$profile,$group)
            } finally {
                if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                $referenceServer.WaitForExit()
            }
            $portPath = Join-Path $stage "tls12-$resumption-$group-$profile-port"
            $native = Start-BhashListener $compat $stage $portPath "tls12-$resumption $profile $group"
            try {
                foreach ($round in 0,1,2) {
                    $sessionArgs = @('-sess_out',"tls12-$resumption-$group-$profile.session")
                    $expected = 'New'
                    if ($round -gt 0) {
                        $sessionArgs = @('-sess_in',"tls12-$resumption-$group-$profile.session")
                        $expected = 'Reused'
                    }
                    $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @options `
                        @ticketOptions -verify_return_error -CAfile compat-ca.pem -servername $site -verify_hostname $site `
                        -ign_eof @sessionArgs 2>tls12-cache.err
                    $page = $reply -join "`n"
                    Assert-Condition ($LASTEXITCODE -eq 0 -and $page -match "$expected, TLSv1.2" -and $page -match 'OpenSSL compatibility') `
                        "TLS 1.2 $profile session round $round failed. $(Get-Content tls12-cache.err)"
                }
                Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) 'TLS 1.2 session server failed.'
                Get-Content $portPath
            } finally {
                if (!$native.Process.HasExited) { $native.Process.Kill() }
            }
        }
    }
    foreach ($profile in 'ec','rsa') {
        $suite = 'ECDHE-ECDSA-AES128-GCM-SHA256'
        $site = 'server.example.test'
        $identity = @('-cert','tls-server.pem','-key','server.key')
        if ($profile -eq 'rsa') {
            $suite = 'ECDHE-RSA-AES128-GCM-SHA256'
            $site = 'other.example.test'
            $identity = @('-cert','sni-server.pem','-key','cms-recipient.key')
        }
        $options = @('-dtls1_2','-cipher',$suite,'-groups','X25519:P-256','-quiet','-ign_eof','-mtu','1200')
        foreach ($driver in $dtls,$dtlsCompat) {
            $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
            $udpPort = $udp.Client.LocalEndPoint.Port
            $udp.Dispose()
            $argsServer = @('s_server','-accept',"127.0.0.1:$udpPort",'-listen','-naccept','1','-cert_chain','tls-chain.pem') +
                $options + $identity
            $referenceServer = Start-Process -FilePath $OpenSsl -ArgumentList $argsServer -WorkingDirectory $stage `
                -WindowStyle Hidden -PassThru -RedirectStandardInput (Join-Path $stage 'dtls-input') `
                -RedirectStandardOutput (Join-Path $stage 'dtls-server.log') -RedirectStandardError (Join-Path $stage 'dtls-server.err')
            try {
                Start-Sleep -Milliseconds 300
                Invoke-Checked $driver @("$udpPort",$profile)
                Assert-Condition ($referenceServer.WaitForExit(10000) -and $referenceServer.ExitCode -eq 0) 'DTLS OpenSSL server failure'
                Assert-Condition ((Get-Content dtls-server.log -Raw) -match 'bhash-dtls') 'DTLS OpenSSL server payload missing'
            } finally {
                if (!$referenceServer.HasExited) { $referenceServer.Kill() }
            }
            $portPath = Join-Path $stage "dtls-$(Split-Path $driver -Leaf)-$profile-port"
            $native = Start-BhashListener $driver $stage $portPath $profile
            try {
                $reply = 'openssl-dtls' | & $OpenSsl s_client -connect "127.0.0.1:$($native.Port)" @options `
                    -verify_return_error -CAfile compat-ca.pem -servername $site -verify_hostname $site 2>dtls-client.err
                Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'bhash-dtls') `
                    "DTLS 1.2 $profile server failed. $(Get-Content dtls-client.err)"
                Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) 'DTLS 1.2 server failed.'
                Get-Content $portPath
            } finally {
                if (!$native.Process.HasExited) { $native.Process.Kill() }
            }
        }
    }
    foreach ($profile in 'ec','rsa') {
        $site = 'server.example.test'
        $identity = @('compat-chain.pem','compat-key.pem')
        if ($profile -eq 'rsa') {
            $site = 'other.example.test'
            $identity = @('compat-site.pem','compat-site.key')
        }
        foreach ($group in 'X25519','X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024') {
            foreach ($driver in $quic,$quicCompat) {
                $arguments = $identity + $group
                if ($driver -eq $quicCompat -and $group -eq 'X25519') { $arguments += 'drop' }
                $portPath = Join-Path $stage "quic-reference-$profile-$group-$(Split-Path $driver -Leaf)"
                $referenceServer = Start-Process -FilePath $quicReference -WorkingDirectory $stage -WindowStyle Hidden `
                    -ArgumentList $arguments -PassThru -RedirectStandardOutput $portPath `
                    -RedirectStandardError (Join-Path $stage 'quic-reference.err')
                try {
                    $udpPort = 0
                    for ($i = 0; $i -lt 100 -and !$udpPort -and !$referenceServer.HasExited; $i++) {
                        if (Test-Path $portPath) { [void][int]::TryParse((Get-Content $portPath -Raw),[ref]$udpPort) }
                        if (!$udpPort) { Start-Sleep -Milliseconds 25 }
                    }
                    Assert-Condition ($udpPort -gt 0) "OpenSSL QUIC listener failed. $(Get-Content quic-reference.err)"
                    Invoke-Checked $driver @("$udpPort",$profile,$group)
                    Assert-Condition ($referenceServer.WaitForExit(10000) -and $referenceServer.ExitCode -eq 0) 'OpenSSL QUIC server failure'
                } finally {
                    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                }
            }
            $portPath = Join-Path $stage "quic-$profile-$group"
            $native = Start-BhashListener $quic $stage $portPath $profile $group
            try {
                $reply = 'openssl-quic' | & $OpenSsl s_client -quic -connect "127.0.0.1:$($native.Port)" `
                    -alpn bhash-test -groups $group -ciphersuites TLS_AES_128_GCM_SHA256 -quiet -ign_eof `
                    -verify_return_error -CAfile compat-ca.pem -servername $site -verify_hostname $site 2>quic-client.err
                Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'bhash-quic') `
                    "QUIC $profile server failed. $(Get-Content quic-client.err)"
                Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) 'QUIC server failure'
                Get-Content $portPath
            } finally {
                if (!$native.Process.HasExited) { $native.Process.Kill() }
            }
            foreach ($serverDriver in $quicCompat,$quicCompatReference) {
                $clientDriver = if ($serverDriver -eq $quicCompat) { $quicCompatReference } else { $quicCompat }
                $portPath = Join-Path $stage "quic-compat-$profile-$group-$(Split-Path $serverDriver -Leaf)"
                $native = Start-BhashListener $serverDriver $stage $portPath $profile $group
                try {
                    $nativeClient = Start-Process -FilePath $clientDriver -WorkingDirectory $stage -WindowStyle Hidden `
                        -ArgumentList @("pair","$($native.Port)",$profile,$group) -PassThru `
                        -RedirectStandardError (Join-Path $stage 'quic-pair.err')
                    $finished = $nativeClient.WaitForExit(20000)
                    if (!$finished -or $nativeClient.ExitCode -ne 0) {
                        Get-Content $portPath
                        Write-Host "Listener exited $($native.Process.HasExited)"
                        Get-Content "$portPath.err"
                        Get-Content quic-pair.err
                        throw "QUIC clients failed for $profile $group with listener $serverDriver"
                    }
                    Assert-Condition ($native.Process.WaitForExit(10000) -and $native.Process.ExitCode -eq 0) "QUIC listener failed. $(Get-Content "$portPath.err")"
                    Get-Content $portPath
                } finally {
                    if ($nativeClient -and !$nativeClient.HasExited) { $nativeClient.Kill() }
                    if (!$native.Process.HasExited) { $native.Process.Kill() }
                }
            }
        }
        $caseNumber = 0
        foreach ($case in @(
            'MLKEM512,MLKEM512,TLS_AES_128_GCM_SHA256,MLKEM512',
            'MLKEM768,MLKEM768,TLS_AES_128_GCM_SHA256,MLKEM768',
            'X25519,X25519,TLS_CHACHA20_POLY1305_SHA256,X25519',
            'X25519,X25519,TLS_AES_256_GCM_SHA384,X25519',
            'MLKEM768,MLKEM768,TLS_AES_256_GCM_SHA384,MLKEM768',
            'MLKEM1024,MLKEM1024,TLS_CHACHA20_POLY1305_SHA256,MLKEM1024',
            '*X25519:*MLKEM768,MLKEM768/X25519,TLS_AES_256_GCM_SHA384,MLKEM768',
            'X25519:MLKEM1024,MLKEM1024,TLS_CHACHA20_POLY1305_SHA256,MLKEM1024',
            'X25519:SecP256r1MLKEM768,SecP256r1MLKEM768,TLS_AES_128_GCM_SHA256,SecP256r1MLKEM768'
        )) {
            $caseNumber++
            $clientGroups, $serverGroups, $suite, $expected = $case.Split(',')
            Write-Host "QUIC negotiation $profile $case"
            foreach ($serverDriver in $quicCompat,$quicCompatReference) {
                $clientDriver = if ($serverDriver -eq $quicCompat) { $quicCompatReference } else { $quicCompat }
                $portPath = Join-Path $stage "quic-negotiation-$profile-$caseNumber-$(Split-Path $serverDriver -Leaf)"
                $native = Start-BhashListener $serverDriver $stage $portPath $profile @($serverGroups,$suite,$expected)
                try {
                    $nativeClient = Start-Process -FilePath $clientDriver -WorkingDirectory $stage -WindowStyle Hidden `
                        -ArgumentList @("pair","$($native.Port)",$profile,$clientGroups,$suite,$expected) -PassThru `
                        -RedirectStandardError (Join-Path $stage 'quic-pair.err')
                    if (!$nativeClient.WaitForExit(20000) -or $nativeClient.ExitCode -ne 0 -or
                        !$native.Process.WaitForExit(10000) -or $native.Process.ExitCode -ne 0) {
                        Get-Content "$portPath.err"
                        Get-Content quic-pair.err
                        throw "QUIC negotiation failed for $case with listener $serverDriver"
                    }
                    Get-Content $portPath
                } finally {
                    if ($nativeClient -and !$nativeClient.HasExited) { $nativeClient.Kill() }
                    if (!$native.Process.HasExited) { $native.Process.Kill() }
                }
            }
        }
    }
    foreach ($protocol in 'tls1_3','tls1_2') {
        $serverMode = '0'
        $suiteOptions = @('-ciphersuites','TLS_AES_128_GCM_SHA256')
        if ($protocol -eq 'tls1_2') {
            $serverMode = '0 ocsp12'
            $suiteOptions = @('-cipher','ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256','-groups','X25519:P-256')
        }
        $compatPortPath = Join-Path $stage "compat-$protocol-port"
        $nativeServer = Start-Process -FilePath $compat -ArgumentList $serverMode -WorkingDirectory $stage -PassThru `
            -WindowStyle Hidden -RedirectStandardOutput $compatPortPath -RedirectStandardError (Join-Path $stage 'compat.err')
        $compatPort = 0
        for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
            if ((Get-Content -LiteralPath $compatPortPath -First 1) -match '^(\d+)$') {
                $compatPort = [int]$Matches[1]
                break
            }
            Start-Sleep -Milliseconds 50
        }
        Assert-Condition ($compatPort -gt 0) "OpenSSL compatibility server did not start. $(Get-Content compat.err)"
        $compatClient = @('s_client','-connect',"127.0.0.1:$compatPort","-$protocol",'-verify_return_error',
            '-CAfile','compat-ca.pem','-alpn','h2,http/1.1','-cert','tls-client.pem','-key','client.key',
            '-cert_chain','tls-chain.pem','-ign_eof') + $suiteOptions
        foreach ($site in 'server.example.test','other.example.test','none') {
            $name = @('-servername',$site,'-verify_hostname',$site,'-status')
            if ($site -eq 'none') { $name = @('-noservername','-verify_hostname','server.example.test') }
            $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl @compatClient @name 2>compat-client.err
            Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'OpenSSL compatibility') `
                "OpenSSL compatibility server failed for $site. $(Get-Content compat.err,compat-client.err)"
            if ($site -ne 'none') {
                $certificate = if ($site -eq 'other.example.test') { 'sni-server.pem' } else { 'tls-server.pem' }
                $serial = (Invoke-Checked $OpenSsl @('x509','-in',$certificate,'-noout','-serial')).Trim().Split('=')[1]
                $page = $reply -join "`n"
                Assert-Condition ($page -match 'Cert Status: good' -and $page -match "Serial Number: $serial") `
                    "Wrong OCSP response for $site."
            }
        }
        $reply = "GET / HTTP/1.0`r`n`r`n" | & $OpenSsl @compatClient -servername unknown.example.test 2>compat-alert
        Assert-Condition ($LASTEXITCODE -ne 0 -and ($reply -join "`n") -notmatch 'OpenSSL compatibility' -and (Get-Content compat-alert -Raw) -match 'unrecognized name') `
            "OpenSSL did not receive the expected unrecognized_name alert. $(Get-Content compat.err,compat-alert)"
        Wait-Success $nativeServer
        Get-Content $compatPortPath
    }
    Invoke-Checked $OpenSsl @('dgst','-sha256','-binary','-out','tls-client.sha256','tls-client.der')
    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
        '-ciphersuites','TLS_CHACHA20_POLY1305_SHA256','-cert','tls-server.pem','-key','server.key',
        '-cert_chain','tls-chain.pem','-Verify','3','-verify_return_error','-CAfile','cms-sign-ca.pem')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    Invoke-Checked $peer @('verify',"$port",'auth')
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()
    "Windows P-256 mTLS Bhash client to $version server and resumption passed"

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'p256-reference.port') 'p256'
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",'p256')
    Wait-Success $nativeServer
    "Windows P-256 mTLS $version client to Bhash server passed"

    # Use the same P-256 certificates with the public TLS commands and redirected stdin.
    $suite = 'TLS_AES_256_GCM_SHA384'
    $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
        '-ciphersuites',$suite,'-cert','tls-server.pem','-key','server.key','-cert_chain','tls-chain.pem',
        '-Verify','3','-verify_return_error','-CAfile','cms-sign-ca.pem','-alpn','http/1.1')
    $referenceServer = Start-Process @launch
    Wait-OpenSslListener $referenceServer $port
    $request = "GET / HTTP/1.0`r`n`r`n"
    $rejected = $request | & $pki s_client -connect "127.0.0.1:$port" -CAfile cms-sign-ca.pem `
        -verify_hostname wrong.example.test -quiet -state 2>cli-rejected.err
    $failure = Get-Content cli-rejected.err -Raw
    Assert-Condition ($LASTEXITCODE -ne 0 -and !$rejected -and $failure -match 'Handshake failed' -and
        $failure -notmatch 'Handshake complete') "Incorrect failed handshake diagnostics. $failure"
    $response = $request | & $pki s_client -connect "127.0.0.1:$port" -servername server.example.test `
        -CAfile cms-sign-ca.pem -cert client-chain.pem -key client.key -alpn h2,http/1.1 `
        -ciphersuites $suite -quiet
    Assert-Condition ($LASTEXITCODE -eq 0 -and ($response -join "`n") -match 'HTTP/1.0 200') 's_client HTTP exchange failed.'
    if (!$referenceServer.HasExited) { $referenceServer.Kill() }
    $referenceServer.WaitForExit()
    "Windows s_client to $version passed mTLS, ALPN and AES-256-GCM"

    $suite = 'TLS_AES_128_GCM_SHA256'
    $cliError = Join-Path $stage 'cli-server.err'
    $nativeServer = Start-Process -FilePath $pki -WorkingDirectory $stage -WindowStyle Hidden -PassThru `
        -ArgumentList @('s_server','-accept','127.0.0.1:0','-www','-naccept','1','-cert','tls-server.pem',
            '-key','server.key','-cert_chain','tls-chain.pem','-Verify','3','-CAfile','cms-sign-ca.pem',
            '-ciphersuites',$suite,'-alpn','http/1.1') -RedirectStandardError $cliError
    $cliPort = 0
    for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
        if ((Get-Content -LiteralPath $cliError -First 1) -match '^ACCEPT (\d+)$') {
            $cliPort = [int]$Matches[1]
            break
        }
        Start-Sleep -Milliseconds 50
    }
    Assert-Condition ($cliPort -gt 0) "s_server did not start. $(Get-Content $cliError)"
    $response = $request | & $OpenSsl s_client -connect "127.0.0.1:$cliPort" -tls1_3 -verify_return_error `
        -verify_hostname server.example.test -CAfile cms-sign-ca.pem -cert tls-client.pem `
        -cert_chain tls-chain.pem -key client.key -alpn http/1.1 -ciphersuites $suite -quiet 2>cli-client.err
    Assert-Condition ($LASTEXITCODE -eq 0) "OpenSSL s_client failed. $(Get-Content cli-client.err)"
    Wait-Success $nativeServer
    $page = $response -join "`n"
    Assert-Condition ($page -match 'HTTP/1.0 200' -and $page -match 'ALPN protocol: http/1.1' -and
        $page -match "Ciphersuite: $suite") 's_server HTTP exchange failed.'
    "Windows s_server to $version passed mTLS, ALPN and AES-128-GCM"

    Invoke-Checked python @((Join-Path $PSScriptRoot 'verify_cli_groups.py'),$pki,$OpenSsl,$quicReference,
        'tls-server.pem','cms-sign-issuer.pem')

    foreach ($command in 's_client','s_server') {
        $helpText = & $pki $command -help
        Assert-Condition ($LASTEXITCODE -eq 0 -and ($helpText -join ' ') -match '-quic') "Missing QUIC help for $command"
        & $pki $command -quic -cert compat-chain.pem -key compat-key.pem 2>bad-quic.err
        Assert-Condition ($LASTEXITCODE -ne 0) "Missing QUIC ALPN accepted for $command"
        foreach ($invalid in '-tls1_2','-dtls1_2','-mtu 1200','-groups unsupported','-cipher ECDHE-RSA-AES128-GCM-SHA256') {
            $badOptions = $invalid.Split(' ')
            & $pki $command -quic -alpn bhash-test @badOptions -cert compat-chain.pem -key compat-key.pem 2>bad-quic.err
            Assert-Condition ($LASTEXITCODE -ne 0) "Invalid QUIC options accepted for $command $invalid"
        }
    }
    $quicInput = Join-Path $stage 'cli-quic-input'
    [IO.File]::WriteAllText($quicInput, "bhash-quic`n")
    foreach ($profile in 'ec','rsa') {
        $site = 'server.example.test'
        $identity = @('compat-chain.pem','compat-key.pem')
        $suite = 'TLS_AES_256_GCM_SHA384'
        if ($profile -eq 'rsa') {
            $site = 'other.example.test'
            $identity = @('compat-site.pem','compat-site.key')
            $suite = 'TLS_CHACHA20_POLY1305_SHA256'
        }
        foreach ($group in 'X25519','MLKEM512','MLKEM768','MLKEM1024','X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024') {
            $arguments = $identity + $group
            $groups = @('-groups',$group)
            if ($group -eq 'X25519') {
                $arguments += 'drop'
                $groups = @()
            }
            $portPath = Join-Path $stage "cli-quic-$profile-$group-port"
            $referenceServer = Start-Process -FilePath $quicReference -WorkingDirectory $stage -WindowStyle Hidden `
                -ArgumentList $arguments -PassThru -RedirectStandardOutput $portPath `
                -RedirectStandardError (Join-Path $stage 'cli-quic-reference.err')
            $udpPort = 0
            for ($i = 0; $i -lt 100 -and !$udpPort -and !$referenceServer.HasExited; $i++) {
                if (Test-Path $portPath) { [void][int]::TryParse((Get-Content $portPath -Raw),[ref]$udpPort) }
                if (!$udpPort) { Start-Sleep -Milliseconds 25 }
            }
            Assert-Condition ($udpPort -gt 0) "OpenSSL QUIC listener failed. $(Get-Content cli-quic-reference.err)"
            $clientArgs = @('s_client','-quic','-connect',"127.0.0.1:$udpPort",'-alpn','bhash-test',
                '-servername',$site,'-verify_hostname',$site,'-CAfile','compat-ca.pem','-showcerts','-state','-no_ign_eof') + $groups
            $nativeClient = Start-Process -FilePath $pki -WorkingDirectory $stage -WindowStyle Hidden -PassThru `
                -ArgumentList $clientArgs -RedirectStandardInput $quicInput `
                -RedirectStandardOutput (Join-Path $stage 'cli-quic-out') -RedirectStandardError (Join-Path $stage 'cli-quic-err')
            Wait-Success $nativeClient
            Wait-Success $referenceServer
            $details = Get-Content cli-quic-err -Raw
            if ($group -eq 'X25519') {
                # The reference listener intentionally drops the first Initial.
                Assert-Condition ($details -match 'QUIC probes sent: [1-9][0-9]*' -and
                    $details -match 'HelloRetryRequest: no') "QUIC probe diagnostics missing. $details"
            }
            Assert-Condition ((Get-Content cli-quic-out -Raw) -match 'openssl-quic' -and
                $details -match 'Protocol version: QUICv1' -and $details -match 'Ciphersuite: TLS_AES_128_GCM_SHA256' -and
                $details -match 'ALPN protocol: bhash-test' -and $details -match 'Verification: OK' -and
                $details -match 'BEGIN CERTIFICATE') "QUIC s_client $profile $group failed. $details"

            $cliError = Join-Path $stage "cli-quic-$profile-$group.err"
            $cliArgs = @('s_server','-quic','-accept','127.0.0.1:0','-www','-naccept','1','-alpn','bhash-test',
                '-cert',$identity[0],'-key',$identity[1],'-ciphersuites',$suite) + $groups
            $nativeServer = Start-Process -FilePath $pki -WorkingDirectory $stage -WindowStyle Hidden -PassThru `
                -ArgumentList $cliArgs -RedirectStandardError $cliError
            $cliPort = 0
            for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
                if ((Get-Content -LiteralPath $cliError -First 1) -match '^ACCEPT (\d+)$') {
                    $cliPort = [int]$Matches[1]
                    break
                }
                Start-Sleep -Milliseconds 50
            }
            Assert-Condition ($cliPort -gt 0) "QUIC listener failed. $(Get-Content $cliError)"
            $reply = $request | & $OpenSsl s_client -quic -connect "127.0.0.1:$cliPort" -alpn bhash-test `
                -groups $group -ciphersuites $suite -verify_return_error -CAfile compat-ca.pem -servername $site `
                -verify_hostname $site -quiet -ign_eof 2>cli-quic-openssl.err
            Assert-Condition ($LASTEXITCODE -eq 0) "QUIC OpenSSL client failed. $(Get-Content cli-quic-openssl.err)"
            Wait-Success $nativeServer
            $page = $reply -join "`n"
            Assert-Condition ($page -match 'HTTP/1.0 200' -and $page -match 'Protocol version: QUICv1' -and
                $page -match "Ciphersuite: $suite" -and $page -match 'ALPN protocol: bhash-test') "QUIC s_server $profile $group failed."
            "QUIC CLI $profile $group passed in both directions"
        }
    }

    foreach ($command in 's_client','s_server') {
        $helpText = & $pki $command -help
        Assert-Condition ($LASTEXITCODE -eq 0 -and ($helpText -join ' ') -match '-dtls1_2') "Missing DTLS 1.2 help for $command"
        foreach ($invalid in '-tls1_2','-tls1_3','-mtu 255','-mtu 1201','-cipher ECDHE-RSA-AES256-GCM-SHA384') {
            $badOptions = $invalid.Split(' ')
            & $pki $command -dtls1_2 @badOptions -cert compat-chain.pem -key compat-key.pem 2>bad-dtls.err
            Assert-Condition ($LASTEXITCODE -ne 0) "Invalid DTLS options accepted for $command $invalid"
        }
    }
    foreach ($auth in 'ECDSA','RSA') {
        $suite = "ECDHE-$auth-AES128-GCM-SHA256"
        $site = 'server.example.test'
        $identity = @('-cert','tls-server.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-key.pem')
        if ($auth -eq 'RSA') {
            $site = 'other.example.test'
            $identity = @('-cert','sni-server.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-site.key')
        }
        $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        $udpPort = $udp.Client.LocalEndPoint.Port
        $udp.Dispose()
        $argsServer = @('s_server','-accept',"127.0.0.1:$udpPort",'-dtls1_2','-listen','-naccept','1',
            '-cipher',$suite,'-alpn','http/1.1','-mtu','1200','-quiet','-ign_eof') + $identity
        $referenceServer = Start-Process -FilePath $OpenSsl -ArgumentList $argsServer -WorkingDirectory $stage `
            -WindowStyle Hidden -PassThru -RedirectStandardInput (Join-Path $stage 'dtls-input') `
            -RedirectStandardOutput (Join-Path $stage 'cli-dtls-server.log') -RedirectStandardError (Join-Path $stage 'cli-dtls-server.err')
        $nativeClient = [Diagnostics.Process]::new()
        $started = $false
        try {
            Start-Sleep -Milliseconds 300
            $start = $nativeClient.StartInfo
            $start.FileName = $pki
            $start.WorkingDirectory = $stage
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardInput = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $clientArgs = @('s_client','-connect',"127.0.0.1:$udpPort",'-dtls1_2','-cipher',$suite,'-mtu','1200',
                '-CAfile','compat-ca.pem','-servername',$site,'-verify_hostname',$site,'-alpn','h2,http/1.1',
                '-showcerts','-no_ign_eof')
            foreach ($item in $clientArgs) { $start.ArgumentList.Add($item) }
            $started = $nativeClient.Start()
            $diagnostics = $nativeClient.StandardError.ReadToEndAsync()
            $reply = $nativeClient.StandardOutput.ReadLineAsync()
            $nativeClient.StandardInput.WriteLine('bhash-dtls')
            Assert-Condition ($reply.Wait(15000) -and $reply.Result -eq 'openssl-dtls') "DTLS s_client $suite payload missing."
            $nativeClient.StandardInput.Close()
            Wait-Success $nativeClient
            Wait-Success $referenceServer
            Assert-Condition ((Get-Content cli-dtls-server.log -Raw) -match 'bhash-dtls') 'DTLS OpenSSL server payload missing.'
            $details = $diagnostics.Result
            Assert-Condition ($details -match 'Protocol version: DTLSv1.2' -and $details -match "Ciphersuite: $suite" -and
                $details -match 'ALPN protocol: http/1.1' -and $details -match 'Verification: OK' -and
                $details -match 'BEGIN CERTIFICATE') "DTLS s_client $suite failed. $details"
        } finally {
            if (!$referenceServer.HasExited) { $referenceServer.Kill() }
            if ($started -and !$nativeClient.HasExited) { $nativeClient.Kill(); $nativeClient.WaitForExit() }
            $nativeClient.Dispose()
            $nativeClient = $null
        }

        $cliError = Join-Path $stage 'cli-dtls-listener.err'
        $cliArgs = @('s_server','-accept','127.0.0.1:0','-dtls1_2','-mtu','512','-www','-naccept','1',
            '-alpn','http/1.1') + $identity
        $nativeServer = Start-Process -FilePath $pki -WorkingDirectory $stage -WindowStyle Hidden -PassThru `
            -ArgumentList $cliArgs -RedirectStandardError $cliError
        $cliPort = 0
        for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
            if ((Get-Content -LiteralPath $cliError -First 1) -match '^ACCEPT (\d+)$') {
                $cliPort = [int]$Matches[1]
                break
            }
            Start-Sleep -Milliseconds 50
        }
        Assert-Condition ($cliPort -gt 0) "DTLS listener failed. $(Get-Content $cliError)"
        $reply = $request | & $OpenSsl s_client -connect "127.0.0.1:$cliPort" -dtls1_2 -cipher $suite `
            -groups X25519:P-256 -mtu 1200 -verify_return_error -CAfile compat-ca.pem -servername $site `
            -verify_hostname $site -alpn http/1.1 -quiet -ign_eof 2>cli-dtls-openssl.err
        Assert-Condition ($LASTEXITCODE -eq 0) "DTLS OpenSSL client failed. $(Get-Content cli-dtls-openssl.err)"
        Wait-Success $nativeServer
        $page = $reply -join "`n"
        Assert-Condition ($page -match 'HTTP/1.0 200' -and $page -match 'Protocol version: DTLSv1.2' -and
            $page -match "Ciphersuite: $suite" -and $page -match 'ALPN protocol: http/1.1') "DTLS s_server $suite failed."
        "DTLS 1.2 CLI $suite passed in both directions"
    }

    foreach ($command in 's_client','s_server') {
        $helpText = & $pki $command -help
        Assert-Condition ($LASTEXITCODE -eq 0 -and ($helpText -join ' ') -match '-tls1_2') "Missing TLS 1.2 help for $command"
        & $pki $command -tls1_2 -tls1_3 -cert compat-chain.pem -key compat-key.pem 2>bad-cli12.err
        Assert-Condition ($LASTEXITCODE -ne 0) 'Conflicting TLS versions were accepted.'
        & $pki $command -tls1_2 -ciphersuites TLS_AES_128_GCM_SHA256 -cert compat-chain.pem -key compat-key.pem 2>bad-cli12.err
        Assert-Condition ($LASTEXITCODE -ne 0) 'TLS 1.3 cipher suite was accepted for TLS 1.2.'
        & $pki $command -tls1_2 -cipher 'ECDHE-RSA-AES128-GCM-SHA256:' -cert compat-chain.pem -key compat-key.pem 2>bad-cli12.err
        Assert-Condition ($LASTEXITCODE -ne 0) 'Empty TLS 1.2 cipher name was accepted.'
    }
    foreach ($auth in 'ECDSA','RSA') {
        $site = 'server.example.test'
        $serverIdentity = @('-cert','tls-server.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-key.pem')
        if ($auth -eq 'RSA') {
            $site = 'other.example.test'
            $serverIdentity = @('-cert','sni-server.pem','-cert_chain','cms-sign-issuer.pem','-key','compat-site.key')
        }
        foreach ($cipher in 'AES128-GCM-SHA256','AES256-GCM-SHA384','CHACHA20-POLY1305') {
            $suite = "ECDHE-$auth-$cipher"
            $serverStatus = @()
            $clientStatus = @()
            if ($suite -eq 'ECDHE-ECDSA-AES128-GCM-SHA256') {
                $serverStatus = @('-status_file','compat-server.der.ocsp')
                $clientStatus = @('-status')
            }
            $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-tls1_2','-www',
                '-cipher',$suite,'-alpn','http/1.1','-Verify','2','-verify_return_error','-CAfile','compat-ca.pem') +
                $serverIdentity + $serverStatus
            $referenceServer = Start-Process @launch
            try {
                Wait-OpenSslListener $referenceServer $port
                $reply = $request | & $pki s_client -connect "127.0.0.1:$port" -tls1_2 -cipher $suite `
                    -servername $site -verify_hostname $site -CAfile compat-ca.pem -cert compat-client.pem `
                    -key compat-client.key -alpn h2,http/1.1 -showcerts -ign_eof @clientStatus 2>cli12-client.err
                $diagnostics = Get-Content cli12-client.err -Raw
                Assert-Condition ($LASTEXITCODE -eq 0 -and ($reply -join "`n") -match 'HTTP/1.0 200' -and
                    $diagnostics -match 'Protocol version: TLSv1.2' -and $diagnostics -match "Ciphersuite: $suite" -and
                    $diagnostics -match 'ALPN protocol: http/1.1' -and $diagnostics -match 'Verification: OK' -and
                    $diagnostics -match 'BEGIN CERTIFICATE') "TLS 1.2 s_client $suite failed. $diagnostics"
            } finally {
                if (!$referenceServer.HasExited) { $referenceServer.Kill() }
                $referenceServer.WaitForExit()
            }
            $cliError = Join-Path $stage 'cli12-server.err'
            $cliArgs = @('s_server','-accept','127.0.0.1:0','-tls1_2','-www','-naccept','1',
                '-cipher',"ECDHE-RSA-${cipher}:ECDHE-ECDSA-$cipher",'-Verify','2','-CAfile','compat-ca.pem',
                '-alpn','http/1.1') + $serverIdentity + $serverStatus
            $nativeServer = Start-Process -FilePath $pki -WorkingDirectory $stage -WindowStyle Hidden -PassThru `
                -ArgumentList $cliArgs -RedirectStandardError $cliError
            $cliPort = 0
            for ($i = 0; $i -lt 100 -and !$nativeServer.HasExited; $i++) {
                if ((Get-Content -LiteralPath $cliError -First 1) -match '^ACCEPT (\d+)$') {
                    $cliPort = [int]$Matches[1]
                    break
                }
                Start-Sleep -Milliseconds 50
            }
            Assert-Condition ($cliPort -gt 0) "TLS 1.2 listener failed. $(Get-Content $cliError)"
            $reply = $request | & $OpenSsl s_client -connect "127.0.0.1:$cliPort" -tls1_2 -cipher $suite `
                -verify_return_error -CAfile compat-ca.pem -servername $site -verify_hostname $site `
                -cert tls-client.pem -cert_chain cms-sign-issuer.pem -key compat-client.key `
                -alpn http/1.1 -quiet @clientStatus 2>cli12-openssl.err
            Assert-Condition ($LASTEXITCODE -eq 0) "TLS 1.2 OpenSSL client failed. $(Get-Content cli12-openssl.err)"
            Wait-Success $nativeServer
            $page = $reply -join "`n"
            Assert-Condition ($page -match 'HTTP/1.0 200' -and $page -match 'Protocol version: TLSv1.2' -and
                $page -match "Ciphersuite: $suite" -and $page -match 'ALPN protocol: http/1.1') "TLS 1.2 s_server $suite failed."
            "TLS 1.2 CLI $suite passed in both directions"
        }
    }

    foreach ($suite in 'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384') {
        $launch.ArgumentList = @('s_server','-accept',"127.0.0.1:$port",'-www','-tls1_3','-groups','X25519',
            '-ciphersuites',$suite,'-cert','tls-server.pem','-key','server.key',
            '-cert_chain','tls-chain.pem','-Verify','3','-verify_return_error','-CAfile','cms-sign-ca.pem')
        $referenceServer = Start-Process @launch
        Wait-OpenSslListener $referenceServer $port
        Invoke-Checked $peer @('verify',"$port",'gcm')
        if (!$referenceServer.HasExited) { $referenceServer.Kill() }
        $referenceServer.WaitForExit()
        "Windows $suite Bhash client to $version server passed mTLS and application data"

        $profile = if ($suite -eq 'TLS_AES_128_GCM_SHA256') { 'aes128' } else { 'b-aes256' }
        $listener = Start-BhashListener $peer $stage (Join-Path $stage "$suite.port") 'p256'
        $nativeServer = $listener.Process
        Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)",$profile)
        Wait-Success $nativeServer
        "Windows $suite $version client to Bhash server passed mTLS and application data"
    }

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'p256-peer.port') 'p256'
    $nativeServer = $listener.Process
    Invoke-Checked $peer @('verify',"$($listener.Port)",'yes-p256')
    Wait-Success $nativeServer
    "Windows P-256 mTLS Bhash peers passed"

    $listener = Start-BhashListener $peer $stage (Join-Path $stage 'reference.port')
    $nativeServer = $listener.Process
    Invoke-Checked $reference @($cryptoDll,$sslDll.FullName,"$($listener.Port)")
    Wait-Success $nativeServer
    "$version client and Bhash TLS 1.3 server passed TCP loopback and close_notify"
} catch {
    if ($nativeServer -and $nativeServer.HasExited) {
        "Bhash listener exited with status $($nativeServer.ExitCode)"
    }
    if ($cliError -and (Test-Path -LiteralPath $cliError)) { Get-Content -LiteralPath $cliError -Tail 12 }
    foreach ($log in @('server.err','client.err','cli-dtls-server.err','cli-dtls-listener.err','cli-dtls-openssl.err',
        'cli-quic-reference.err','cli-quic-err','cli-quic-openssl.err')) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 12 }
    }
    throw
} finally {
    foreach ($process in @($nativeClient,$nativeServer,$referenceServer,$ocspServer)) {
        if ($process -and !$process.HasExited) { $process.Kill(); $process.WaitForExit() }
    }
    $env:OPENSSL_CONF = $oldOpenSslConfig
    $env:SSL_CERT_FILE = $oldCaFile
    $env:SSL_CERT_DIR = $oldCaDir
    Pop-Location
    if ([IO.Path]::GetFullPath($stage).StartsWith($output + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
