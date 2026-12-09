# Needle

**Needle** (`v0.1.0`) is a lightweight, zero-dependency Java CLI HTTP vulnerability scanner. It inspects web targets for common HTTP security misconfigurations—missing security headers, weak HTTPS enforcement, permissive CORS policies, unsafe HTTP methods, information disclosure, open directory listings, and outdated frontend libraries.

---

## What Needle Checks

| Flag | Check | Details |
| :--- | :--- | :--- |
| `--headers` | **Security Headers** | Checks `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` / CSP `frame-ancestors`, `Referrer-Policy`, and `Strict-Transport-Security` (`max-age=` on HTTPS targets). |
| `--https` | **HTTPS Enforcement** | Probes the `http://` equivalent of the target URL and checks whether it permanently redirects (`301`/`308`) to `https://`, uses a temporary redirect (`302`/`307`), or fails to enforce HTTPS. |
| `--cors` | **CORS Misconfiguration** | Sends an arbitrary `Origin` probe (`https://scanner-probe.example.invalid`) and flags reflected origins (with or without `Access-Control-Allow-Credentials: true`) and wildcard `*`. |
| `--methods` | **Unsafe HTTP Methods** | Probes `OPTIONS`, `TRACE`, `PUT`, and `DELETE`, inspects the `Allow` header (`TRACE`, `PUT`, `DELETE`, `TRACK`, `CONNECT`), and flags unrejected mutating/echo methods. |
| `--infoleak` | **Information Disclosure** | Flags server/framework headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`), stack-trace/SQL error signatures in the response body, and HTML comments containing `todo`, `fixme`, `password`, `secret`, `internal`, or `debug`. |
| `--listing` | **Directory Listing** | Probes `/admin`, `/backup`, `/backups`, `/uploads`, `/static`, `/assets`, and `/.git` for directory index markers (`index of /`, `directory listing for /`, `[to parent directory]`). |
| `--outdated` | **Outdated Frontend Libraries** | Scans `<script src="...">` tags for versions older than baseline thresholds: `jquery` (`3.5.0`), `bootstrap` (`5.0.0`), `lodash` (`4.17.21`), and `moment` (`2.29.4`). |

---

## Installation

Pre-built, self-contained installers are in [`Installers/`](Installers/):

- **Windows:** Run [`Installers/windows/Needle-Setup-Windows.exe`](Installers/windows/Needle-Setup-Windows.exe) (includes a private Java 27 runtime — no Java install required). Supports `--silent` (`--dir <path>`) and `--uninstall`.
- **Linux:** Run:
  ```bash
  chmod +x Installers/linux/Needle-Installer-Linux.sh
  ./Installers/linux/Needle-Installer-Linux.sh
  ```
  *(Automatically downloads a private Eclipse Temurin 25 JRE if Java 25+ is not installed. Uninstall with `--uninstall`.)*
- **macOS:** Double-click [`Installers/mac/Needle-Installer-macOS.command`](Installers/mac/Needle-Installer-macOS.command) or run it from Terminal.
  *(Automatically downloads a private Eclipse Temurin 25 JRE for Apple Silicon/Intel if Java 25+ is not installed. Uninstall with `--uninstall`.)*

---

## Usage

Needle saves its target configuration in `~/.needle/config.properties` (default timeout: `5000` ms).

```bash
# 1. Initialize config file (~/.needle/config.properties)
needle init

# 2. Set target URL and optional request timeout (ms)
needle set url "https://example.com"
needle set timeout 8000

# 3. Run a quick scan (headers + HTTPS enforcement)
needle scan

# 4. Run all checks
needle scan --all

# 5. Run specific checks
needle scan --headers --cors --methods
```

---

## Commands

| Command | Description |
| :--- | :--- |
| `needle init` | Create `~/.needle/config.properties` with default settings (`url=""`, `timeout=5000`). |
| `needle set url <url>` | Set the target URL to scan. |
| `needle set timeout <ms>` | Set the HTTP request timeout in milliseconds (positive integer). |
| `needle scan` | Run the default quick scan (`--headers` and `--https`). |
| `needle scan --all` | Run all 7 HTTP security checks. |
| `needle scan <flags>` | Run one or more specific checks: `--headers`, `--cors`, `--infoleak`, `--https`, `--methods`, `--listing`, `--outdated`. |
| `needle reset` | Reset both `url` and `timeout` to their defaults. |
| `needle reset --url` | Reset only `url`. |
| `needle reset --timeout` | Reset only `timeout`. |
| `needle --help` (`-h`, `help`) | Show CLI help. |
| `needle --version` (`-v`, `version`) | Show the installed Needle version (`needle v0.1.0`). |

---

## How to Rebuild After Making Changes

### Prerequisites
- **JDK 25 or newer** (the project uses Java 25 compact source file syntax in `src/Needle.java` and has no external Maven/Gradle dependencies).
- **Windows PowerShell** (to build `.exe` and package the installers).

### 1. Rebuild Only the Windows Executable (`dist/needle/needle.exe`)
After editing any `.java` file under `src/`:
```powershell
powershell -ExecutionPolicy Bypass -File .\build-exe.ps1
```
What this does:
1. Compiles all `.java` files in `src/` into `build/classes/`.
2. Packages `build/libs/needle-0.1.0.jar` (`Main-Class: Needle`).
3. Runs `jdeps` + `jlink` to build a minimal Java runtime (`java.base,java.net.http`) in `build/runtime/`.
4. Uses `jpackage` (`--type app-image --win-console`) to output `dist/needle/needle.exe`.

Test your changes immediately:
```powershell
.\dist\needle\needle.exe --version
```

### 2. Rebuild All 3 Installers (Windows, Linux, macOS)
After editing Java code or installer templates (`Installers/windows/NeedleSetup.cs`, `Installers/linux/Needle-Installer-Linux.sh.in`, `Installers/mac/Needle-Installer-macOS.command.in`):
```powershell
powershell -ExecutionPolicy Bypass -File .\Installers\build-installers.ps1
```
What this does:
1. Runs `build-exe.ps1` to refresh `dist/needle/` and `build/libs/needle-0.1.0.jar`.
2. Zips `dist/needle/` into `build/needle-app.zip` and compiles `Installers/windows/NeedleSetup.cs` into `Installers/windows/Needle-Setup-Windows.exe`.
3. Base64-encodes `needle-0.1.0.jar` into `Installers/linux/Needle-Installer-Linux.sh` and `Installers/mac/Needle-Installer-macOS.command` with LF (`\n`) line endings.

---

## Project Layout

```text
Needle/
├── src/
│   ├── Needle.java                  # CLI entrypoint & config management
│   ├── network/                     # HttpClient wrapper & HttpResult
│   ├── scan/HttpScan.java           # Scan runner for all checks
│   └── checks/http/                 # CORs, enforcement, header, infoleak, listing, methods, version
├── Installers/
│   ├── build-installers.ps1         # Master installer build script
│   ├── windows/                     # NeedleSetup.cs & Needle-Setup-Windows.exe
│   ├── linux/                       # Needle-Installer-Linux.sh(.in)
│   └── mac/                         # Needle-Installer-macOS.command(.in)
├── build-exe.ps1                    # Compiles src/ and builds dist/needle/needle.exe
└── README.md
```
