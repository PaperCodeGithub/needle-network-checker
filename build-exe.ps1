<#
.SYNOPSIS
    Compiles Needle and packages it as a standalone Windows CLI executable (dist\needle\needle.exe).
#>
[CmdletBinding()]
param(
    [string]$JdkPath = $env:JAVA_HOME,
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"

function Resolve-JdkBin {
    param([string]$Hint)

    $candidates = @()
    if ($Hint) {
        $candidates += (Join-Path $Hint "bin")
        $candidates += $Hint
    }
    $javacOnPath = Get-Command javac.exe -ErrorAction SilentlyContinue
    if ($javacOnPath) {
        $candidates += (Split-Path -Parent $javacOnPath.Source)
    }
    $candidates += Get-ChildItem "C:\Program Files\Java\jdk-*" -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "bin" }
    $candidates += Get-ChildItem "$env:USERPROFILE\.jdks\*" -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "bin" }

    foreach ($bin in $candidates) {
        if ($bin -and (Test-Path (Join-Path $bin "jpackage.exe")) -and (Test-Path (Join-Path $bin "jlink.exe"))) {
            return $bin
        }
    }
    throw "Could not find a JDK with javac, jlink, and jpackage. Set JAVA_HOME or pass -JdkPath."
}

$root = $PSScriptRoot
$jdkBin = Resolve-JdkBin -Hint $JdkPath
Write-Host "Using JDK: $jdkBin"

$buildDir = Join-Path $root "build"
$classesDir = Join-Path $buildDir "classes"
$libsDir = Join-Path $buildDir "libs"
$runtimeDir = Join-Path $buildDir "runtime"
$distDir = Join-Path $root "dist"

foreach ($dir in @($classesDir, $libsDir, $runtimeDir, (Join-Path $distDir "needle"))) {
    if (Test-Path $dir) {
        Remove-Item -Recurse -Force $dir
    }
}
New-Item -ItemType Directory -Force -Path $classesDir, $libsDir, $distDir | Out-Null

# 1. Compile all Java sources
$sources = Get-ChildItem -Recurse -Filter "*.java" (Join-Path $root "src") | ForEach-Object { $_.FullName }
if (-not $sources) {
    throw "No Java source files found under src\."
}
& (Join-Path $jdkBin "javac.exe") -d $classesDir $sources
if ($LASTEXITCODE -ne 0) { throw "javac failed." }

# 2. Package compiled classes into a runnable JAR
$jarPath = Join-Path $libsDir "needle-$Version.jar"
& (Join-Path $jdkBin "jar.exe") --create --file $jarPath --main-class Needle -C $classesDir .
if ($LASTEXITCODE -ne 0) { throw "jar failed." }

# 3. Detect required JDK modules and build a minimal runtime image
$modules = (& (Join-Path $jdkBin "jdeps.exe") --print-module-deps --ignore-missing-deps $jarPath).Trim()
if ($LASTEXITCODE -ne 0 -or -not $modules) {
    $modules = "java.base,java.net.http"
}
Write-Host "Bundling modules: $modules"

& (Join-Path $jdkBin "jlink.exe") `
    --add-modules $modules `
    --strip-debug `
    --no-man-pages `
    --no-header-files `
    --compress=zip-6 `
    --output $runtimeDir
if ($LASTEXITCODE -ne 0) { throw "jlink failed." }

# 4. Create the standalone Windows console app-image (.exe)
& (Join-Path $jdkBin "jpackage.exe") `
    --type app-image `
    --name needle `
    --app-version $Version `
    --input $libsDir `
    --main-jar "needle-$Version.jar" `
    --main-class Needle `
    --runtime-image $runtimeDir `
    --dest $distDir `
    --win-console
if ($LASTEXITCODE -ne 0) { throw "jpackage failed." }

$exePath = Join-Path $distDir "needle\needle.exe"
Write-Host "Built: $exePath"
