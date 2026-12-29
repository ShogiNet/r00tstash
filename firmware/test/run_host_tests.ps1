<#
.SYNOPSIS
    Compiles and runs the r00tstash C++17 host-side firmware unit test suite.
    Links the actual firmware sources (storage_sd, ctf_engine, auth_manager, nvs_vault, vault_crypto)
    against rweather/Crypto and ArduinoJson from PlatformIO libdeps.
#>
param(
    [string]$EmitVectorsDir = ""
)

$ErrorActionPreference = "Stop"

$TestDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$FirmwareDir = Split-Path -Parent $TestDir
$LibDepsDir = Join-Path $FirmwareDir ".pio\libdeps\cardputer"
$CryptoDir  = Join-Path $LibDepsDir "Crypto"
$JsonIncDir = Join-Path $LibDepsDir "ArduinoJson\src"

if (-not (Test-Path $CryptoDir) -or -not (Test-Path $JsonIncDir)) {
    throw "PlatformIO libdeps not found under '$LibDepsDir'. Run 'pio run' in /firmware first."
}

$Compiler = $null
if (Get-Command clang++ -ErrorAction SilentlyContinue) {
    $Compiler = "clang++"
} elseif (Get-Command g++ -ErrorAction SilentlyContinue) {
    $Compiler = "g++"
} else {
    throw "No host C++ compiler found (install clang++ or g++)."
}

$BuildDir = Join-Path $FirmwareDir ".pio\host_tests"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
$OutExe = Join-Path $BuildDir "r00t_host_tests.exe"

$Sources = @(
    (Join-Path $TestDir "test_main.cpp"),
    (Join-Path $TestDir "mocks\host_mocks.cpp"),
    (Join-Path $FirmwareDir "src\vault_crypto.cpp"),
    (Join-Path $FirmwareDir "src\storage_sd.cpp"),
    (Join-Path $FirmwareDir "src\ctf_engine.cpp"),
    (Join-Path $FirmwareDir "src\auth_manager.cpp"),
    (Join-Path $FirmwareDir "src\nvs_vault.cpp"),
    (Join-Path $CryptoDir "Crypto.cpp"),
    (Join-Path $CryptoDir "Hash.cpp"),
    (Join-Path $CryptoDir "SHA256.cpp"),
    (Join-Path $CryptoDir "SHA512.cpp"),
    (Join-Path $CryptoDir "BigNumberUtil.cpp"),
    (Join-Path $CryptoDir "Curve25519.cpp"),
    (Join-Path $CryptoDir "Ed25519.cpp"),
    (Join-Path $CryptoDir "BlockCipher.cpp"),
    (Join-Path $CryptoDir "Cipher.cpp"),
    (Join-Path $CryptoDir "AESCommon.cpp"),
    (Join-Path $CryptoDir "AES256.cpp"),
    (Join-Path $CryptoDir "AuthenticatedCipher.cpp"),
    (Join-Path $CryptoDir "GF128.cpp"),
    (Join-Path $CryptoDir "GHASH.cpp"),
    (Join-Path $CryptoDir "GCM.cpp")
)

$ArgsList = @(
    "-std=c++17",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Wno-unused-parameter",
    "-DARDUINO=10819",
    "-DARDUINOJSON_ENABLE_PROGMEM=0",
    "-DARDUINOJSON_ENABLE_ARDUINO_STRING=1",
    "-DARDUINOJSON_ENABLE_ARDUINO_STREAM=1",
    "-DR00T_FW_VERSION=`"0.1.0`"",
    "-DR00T_SCHEMA_VERSION=1",
    "-I", (Join-Path $TestDir "mocks"),
    "-I", (Join-Path $FirmwareDir "include"),
    "-I", $CryptoDir,
    "-I", $JsonIncDir
) + $Sources + @("-o", $OutExe)

Write-Host "Building host tests with $Compiler..."
& $Compiler @ArgsList
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($EmitVectorsDir -ne "") {
    New-Item -ItemType Directory -Force -Path $EmitVectorsDir | Out-Null
    & $OutExe --emit-vectors $EmitVectorsDir
    exit $LASTEXITCODE
}

& $OutExe
exit $LASTEXITCODE
