$ErrorActionPreference = "Continue"

$InstallDir = Join-Path $env:LOCALAPPDATA "rustzip"
$Cli = Join-Path $InstallDir "rustzip.exe"

Write-Host "=== Disinstallazione rustzip ===" -ForegroundColor Cyan

if (Test-Path $Cli) {
    & $Cli --uninstall-menu
}

$ShortcutPath = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\rustzip.lnk"
if (Test-Path $ShortcutPath) {
    Remove-Item -Force $ShortcutPath
    Write-Host "[OK] Rimosso collegamento Menu Start." -ForegroundColor Green
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath) {
    $Filtered = ($UserPath -split ';') | Where-Object { $_ -and ($_.Trim() -ne $InstallDir) }
    [Environment]::SetEnvironmentVariable("Path", ($Filtered -join ';'), "User")
    Write-Host "[OK] Rimosso dal PATH utente." -ForegroundColor Green
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "[OK] Rimossa cartella $InstallDir." -ForegroundColor Green
}

Write-Host "Disinstallazione completata." -ForegroundColor Cyan
