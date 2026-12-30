$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ReleaseDir = Join-Path $Root "target\release"

# Support both prebuilt GitHub Release archives (binaries next to install.ps1)
# and source checkouts (binaries under target\release).
if ((Test-Path (Join-Path $Root "rustzip.exe")) -and (Test-Path (Join-Path $Root "rustzip-gui.exe"))) {
    $CliSrc = Join-Path $Root "rustzip.exe"
    $GuiSrc = Join-Path $Root "rustzip-gui.exe"
} else {
    $CliSrc = Join-Path $ReleaseDir "rustzip.exe"
    $GuiSrc = Join-Path $ReleaseDir "rustzip-gui.exe"
}

Write-Host "=== Installer rustzip ===" -ForegroundColor Cyan

if (-not (Test-Path $CliSrc) -or -not (Test-Path $GuiSrc)) {
    if (-not (Test-Path (Join-Path $Root "Cargo.toml"))) {
        throw "Binari rustzip.exe / rustzip-gui.exe non trovati accanto a install.ps1."
    }
    Write-Host "Compilazione binari release..."
    Push-Location $Root
    try {
        cargo build --release --bins
        if ($LASTEXITCODE -ne 0) { throw "cargo build fallito (exit $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

$InstallDir = Join-Path $env:LOCALAPPDATA "rustzip"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Copy-Item -Force $CliSrc (Join-Path $InstallDir "rustzip.exe")
Copy-Item -Force $GuiSrc (Join-Path $InstallDir "rustzip-gui.exe")
Write-Host "[OK] Binari copiati in $InstallDir" -ForegroundColor Green

# Add to user PATH (idempotent)
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
$Parts = $UserPath -split ';' | Where-Object { $_ -and ($_.Trim() -ne "") }
if ($Parts -notcontains $InstallDir) {
    $NewPath = (($Parts + $InstallDir) -join ';')
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "[OK] Aggiunto al PATH utente: $InstallDir" -ForegroundColor Green
} else {
    Write-Host "[OK] Gia presente nel PATH utente." -ForegroundColor Green
}

# Create Start Menu shortcut for rustzip-gui.exe
$StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $StartMenu "rustzip.lnk"
$Wsh = New-Object -ComObject WScript.Shell
$Sc = $Wsh.CreateShortcut($ShortcutPath)
$Sc.TargetPath = Join-Path $InstallDir "rustzip-gui.exe"
$Sc.WorkingDirectory = $InstallDir
$Sc.Description = "rustzip - Compressore & Estrattore Universale"
$Sc.Save()
Write-Host "[OK] Collegamento creato nel Menu Start: $ShortcutPath" -ForegroundColor Green

# Register Windows Explorer right-click menu (HKCU, no admin needed)
& (Join-Path $InstallDir "rustzip.exe") --install-menu
if ($LASTEXITCODE -ne 0) { throw "Registrazione menu contestuale fallita" }
Write-Host "[OK] Menu contestuale tasto destro registrato (senza admin)." -ForegroundColor Green

Write-Host ""
Write-Host "Installazione completata!" -ForegroundColor Cyan
Write-Host " - Terminale:  rustzip --help   (riapri il terminale per aggiornare PATH)"
Write-Host " - Interfaccia: cerca 'rustzip' nel Menu Start oppure lancia rustzip-gui.exe"
Write-Host " - Tasto destro su file/cartelle/archivi: Comprimi / Estrai con rustzip"
Write-Host "   (Su Windows 11 le voci classiche appaiono in 'Mostra altre opzioni' / Shift+Tasto destro)"
