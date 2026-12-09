<#
.SYNOPSIS
    Builds all three Needle installers:
      - Installers\windows\Needle-Setup-Windows.exe  (self-contained Windows Setup wizard)
      - Installers\linux\Needle-Installer-Linux.sh   (self-contained Linux setup script)
      - Installers\mac\Needle-Installer-macOS.command (self-contained macOS setup script)
#>
[CmdletBinding()]
param(
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"

$installersDir = $PSScriptRoot
$projectRoot = Split-Path -Parent $installersDir

# 1. Build the Windows app-image and JAR via build-exe.ps1
& (Join-Path $projectRoot "build-exe.ps1") -Version $Version

$distAppDir = Join-Path $projectRoot "dist\needle"
$jarPath = Join-Path $projectRoot "build\libs\needle-$Version.jar"
$zipPath = Join-Path $projectRoot "build\needle-app.zip"

if (-not (Test-Path $distAppDir)) { throw "Missing $distAppDir" }
if (-not (Test-Path $jarPath)) { throw "Missing $jarPath" }

# 2. Zip dist\needle contents for embedding into Needle-Setup-Windows.exe
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $distAppDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)
Write-Host "Created payload archive: $zipPath"

# 3. Compile NeedleSetup.cs -> Needle-Setup-Windows.exe
$csc = Get-ChildItem "C:\Windows\Microsoft.NET\Framework64\v4*\csc.exe" |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $csc) { throw "Could not locate .NET Framework csc.exe" }

$winCs = Join-Path $installersDir "windows\NeedleSetup.cs"
$winExe = Join-Path $installersDir "windows\Needle-Setup-Windows.exe"

& $csc /nologo /target:winexe /optimize+ /out:$winExe `
    /reference:System.Windows.Forms.dll `
    /reference:System.Drawing.dll `
    /reference:System.IO.Compression.dll `
    /reference:System.IO.Compression.FileSystem.dll `
    /resource:"$zipPath,needle-app.zip" `
    $winCs
if ($LASTEXITCODE -ne 0) { throw "csc.exe failed to build Needle-Setup-Windows.exe" }
Write-Host "Built Windows installer: $winExe"

# 4. Generate self-contained Linux and macOS installers with embedded JAR (LF line endings)
$jarBytes = [System.IO.File]::ReadAllBytes($jarPath)
$jarBase64 = [System.Convert]::ToBase64String($jarBytes, [System.Base64FormattingOptions]::InsertLineBreaks) -replace "`r`n", "`n"

function Write-UnixInstaller {
    param(
        [string]$TemplatePath,
        [string]$OutputPath,
        [string]$Payload
    )
    $content = [System.IO.File]::ReadAllText($TemplatePath)
    $content = $content.Replace("{{JAR_BASE64}}", $Payload)
    $content = $content -replace "`r`n", "`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($OutputPath, $content, $utf8NoBom)
}

$linuxOut = Join-Path $installersDir "linux\Needle-Installer-Linux.sh"
Write-UnixInstaller `
    -TemplatePath (Join-Path $installersDir "linux\Needle-Installer-Linux.sh.in") `
    -OutputPath $linuxOut `
    -Payload $jarBase64
Write-Host "Built Linux installer:   $linuxOut"

$macOut = Join-Path $installersDir "mac\Needle-Installer-macOS.command"
Write-UnixInstaller `
    -TemplatePath (Join-Path $installersDir "mac\Needle-Installer-macOS.command.in") `
    -OutputPath $macOut `
    -Payload $jarBase64
Write-Host "Built macOS installer:   $macOut"
