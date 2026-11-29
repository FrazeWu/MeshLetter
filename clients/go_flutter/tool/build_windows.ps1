param([ValidateSet("debug","release")][string]$Mode="release")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$Client = (Get-Location).Path
$Root = (Resolve-Path "../..").Path
# Build-only until native ACL handling and Windows runtime acceptance pass.
if ($env:OS -ne "Windows_NT") { throw "Run on a native Windows build host." }
flutter pub get
if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed" }
flutter build windows "--$Mode" --no-pub
if ($LASTEXITCODE -ne 0) { throw "Windows Flutter build failed" }
$Config = (Get-Culture).TextInfo.ToTitleCase($Mode)
$Bundle = Join-Path $Client "build/windows/x64/runner/$Config"
if (!(Test-Path (Join-Path $Bundle "p2pchat_go_client.exe"))) { throw "Expected x64 runner missing" }
Push-Location (Join-Path $Root "go-core")
try {
    $env:CGO_ENABLED="0"
    go build -trimpath -o (Join-Path $Bundle "p2pchat-go-core.exe") .
    if ($LASTEXITCODE -ne 0) { throw "Go build failed" }
} finally { Pop-Location }
Write-Host "BUILD_ONLY_WINDOWS_BUNDLE=$Bundle"
Write-Warning "Do not distribute: Windows private-directory ACL and native runtime acceptance are still required."
