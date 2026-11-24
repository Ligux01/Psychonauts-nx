# Psychonauts-NX: the Windows side of "Build for Switch.bat". Checks WSL, installs what the build
# needs inside it, copies this folder into WSL, runs tools/setup/build_for_switch.py there and
# opens the result. Run again at any time: finished steps are skipped.
param([string]$Game = "", [string]$Sd = "", [switch]$Check)
$ErrorActionPreference = "Stop"
$Distro = "Ubuntu-24.04"
$Here = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Say($text) { Write-Host $text }
function Stop-With($what, $fix) {
    Write-Host ""
    Write-Host "Stopped: $what" -ForegroundColor Yellow
    Write-Host "What to do: $fix"
    Write-Host ""
    Read-Host "Press Enter to close"
    exit 1
}
function Wsl([string[]]$arguments) { & wsl.exe @arguments | Out-Host; return $LASTEXITCODE }

Say "Psychonauts-NX for Switch"
Say "========================="
Say ""

# WSL and a Linux system to build in.
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Stop-With "Windows Subsystem for Linux (WSL) is not available." `
        "Update Windows 10 or 11, then run this again."
}
$installed = (& wsl.exe --list --quiet 2>$null) -replace "`0", "" | Where-Object { $_.Trim() -ne "" }
$names = @($installed | ForEach-Object { $_.Trim() })
if ($names -notcontains $Distro) {
    $other = $names | Where-Object { $_ -like "Ubuntu*" } | Select-Object -First 1
    if ($other) { $Distro = $other }
}
if ($names -notcontains $Distro) {
    Say "This needs Ubuntu inside WSL (free, from Microsoft; about 1 GB)."
    $answer = Read-Host "Install it now? Windows will ask for permission. [Y/n]"
    if ($answer -match "^[nN]") { Stop-With "Ubuntu is not installed." "Run this again and answer Y." }
    Start-Process wsl.exe -ArgumentList "--install", "-d", $Distro -Verb RunAs -Wait
    Say ""
    Say "Ubuntu is installing. When its window asks, choose a user name and password"
    Say "(anything you like; you will rarely need them). If Windows asks you to restart, do so."
    Stop-With "Ubuntu was just installed." "When it has finished (and after a restart, if asked), double-click Build for Switch.bat again."
}
Say "Using $Distro."

# The tools the build uses, installed as Linux's administrator (no password needed).
Say "Checking the Linux tools (the first time installs them; a few minutes)..."
$packages = "git python3 python3-pip podman build-essential rsync"
$code = Wsl @("-d", $Distro, "-u", "root", "--", "bash", "-c",
    "command -v git >/dev/null && command -v podman >/dev/null && command -v rsync >/dev/null && python3 -m pip --version >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $packages)")
if ($code -ne 0) { Stop-With "Installing the Linux tools failed." "Check your internet connection and run this again." }

# This folder, inside WSL (building on a Windows drive through WSL is very slow).
# The Linux path of this folder (wsl.exe would strip the backslashes of a Windows path).
if ($Here -match '^\\\\wsl(\.localhost|\$)\\[^\\]+(\\.*)?$') {
    $linuxHere = ($Here -replace '^\\\\wsl(\.localhost|\$)\\[^\\]+', '') -replace '\\', '/'
    if (-not $linuxHere) { $linuxHere = "/" }
} elseif ($Here -match '^([A-Za-z]):\\(.*)$') {
    $linuxHere = "/mnt/" + $Matches[1].ToLower() + "/" + ($Matches[2] -replace '\\', '/')
} else {
    Stop-With "This folder ($Here) is not on a drive WSL can reach." "Unzip the project onto a normal drive such as C: and run it from there."
}
if ($linuxHere -like "/mnt/*") {
    Say "Copying the project into WSL (~/psychonauts-nx)..."
    $code = Wsl @("-d", $Distro, "--", "bash", "-c",
        "mkdir -p ~/psychonauts-nx && rsync -a --exclude game --exclude build --exclude references '$linuxHere/' ~/psychonauts-nx/")
    if ($code -ne 0) { Stop-With "Copying the project into WSL failed." "Run this again." }
    $project = "~/psychonauts-nx"
} else {
    $project = "'$linuxHere'"
}

if (-not $Sd -and -not $Check) {
    Say ""
    Say "If your Switch's SD card is in this PC, type its drive letter (for example E) to copy"
    $Sd = Read-Host "the result onto it at the end, or just press Enter to skip"
    if ($Sd) { $Sd = $Sd.Trim().TrimEnd(":", "\") + ":" }
}
$arguments = ""
if ($Game) { $arguments += " --game '" + $Game + "'" }
if ($Sd) { $arguments += " --sd '" + $Sd + "'" }
if ($Check) { $arguments += " --check" }

Say ""
if ($Check) { Say "Checking only (-Check): nothing is built." }
else { Say "Building. The first time takes about 15 minutes or more (it translates the whole game); leave it running." }
$code = Wsl @("-d", $Distro, "--", "bash", "-c", "cd $project && python3 tools/setup/build_for_switch.py$arguments")
if ($code -ne 0) {
    Say ""
    Read-Host "The build stopped (see above). Press Enter to close"
    exit 1
}
if ($Check) { exit 0 }
$card = (& wsl.exe -d $Distro -- bash -c "cd $project && wslpath -w build/setup/sdcard").Trim()
Start-Process explorer.exe $card
Say ""
Read-Host "Finished. The SD card folder is open in Explorer. Press Enter to close"
