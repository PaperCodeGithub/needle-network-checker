# Needle

Needle is a lightweight HTTP security scanner written in pure Java with no external dependencies. It uses `java.net.http.HttpClient` to run targeted, non-destructive checks against web endpoints and report structured findings.

## Current Status

The individual HTTP check modules and the underlying network client are implemented. The unified scan orchestrator (`scan.HttpScan`) is currently a stub, and `Main.java` invokes individual checks directly.

### Implemented Checks

| Check | Class | What It Tests |
| --- | --- | --- |
| Security Headers | `checks.http.header.SecurityHeadersCheck` | Checks for missing `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` (or CSP `frame-ancestors`), `Referrer-Policy`, and `Strict-Transport-Security` (including `max-age=` on HTTPS targets). |
| HTTPS Enforcement | `checks.http.enforcement.HttpsEnforcementCheck` | Requests the `http://` equivalent of the target URL without following redirects and checks whether it returns a permanent (`301`/`308`) or temporary (`302`/`307`) redirect to `https://`. |
| CORS Misconfiguration | `checks.http.CORs.CorsCheck` | Sends a custom `Origin` header (`https://scanner-probe.example.invalid`) and flags reflected origins (with or without `Access-Control-Allow-Credentials: true`) and wildcard `Access-Control-Allow-Origin: *`. |
| Unsafe HTTP Methods | `checks.http.methods.UnsafeHttpMethodsCheck` | Sends `OPTIONS` to inspect the `Allow` header, tests `TRACE` for 200 OK echoing, probes `PUT` and `DELETE` for non-rejected status codes, and flags `TRACK` or `CONNECT` if advertised. |
| Information Disclosure | `checks.http.infoleak.InfoDisclosureCheck` | Inspects response headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`) for version banners, and scans response bodies for stack traces, SQL errors, and HTML comments containing developer/debug keywords. |
| Directory Listing | `checks.http.listing.DirectoryListingCheck` | Requests a list of directory paths and checks HTTP 200 responses for common auto-index markers (`Index of /`, `Directory listing for /`, `[To Parent Directory]`). |
| Outdated Frontend Libraries | `checks.http.version.OutdatedFrontendLibsCheck` | Parses `<script src="...">` tags from HTML responses and compares detected versions of `jquery`, `bootstrap`, `lodash`, and `moment` against baseline minimum versions. |

### In Progress / Planned

- **Scan Orchestration (`scan.HttpScan`)**: Constructor and method signatures (`runAllScan`, `runHeaderScan`, `runCORScan`, `runInfoScan`, `runHttpEnforcement`, `runDirectoryListing`, `runHttpUnsafeMethod`, `runFrontendOutdatedScan`) are defined but not yet wired to the check classes.
- **TLS / SSL Certificate Health**: Listed in `src/built.txt` (certificate expiration, self-signed chains, hostname mismatches, legacy TLS versions), not yet implemented.

## Project Structure

```text
src/
├── Main.java                                  # Entry point for running checks
├── built.txt                                  # Check design notes
├── network/
│   ├── Network.java                           # HttpClient wrapper (timeouts, Redirect.NEVER)
│   └── http/
│       └── HttpResult.java                    # Normalized response and failure container
├── scan/
│   └── HttpScan.java                          # Scan orchestrator (scaffold)
└── checks/
    └── http/
        ├── CORs/
        │   ├── CorsCheck.java
        │   └── CorsFinding.java
        ├── enforcement/
        │   ├── HttpsEnforcementCheck.java
        │   └── HttpsEnforcementFinding.java
        ├── header/
        │   ├── SecurityHeadersCheck.java
        │   └── HeaderFinding.java
        ├── infoleak/
        │   ├── InfoDisclosureCheck.java
        │   └── InfoDisclosureFinding.java
        ├── listing/
        │   ├── DirectoryListingCheck.java
        │   └── DirectoryListingFinding.java
        ├── methods/
        │   ├── UnsafeHttpMethodsCheck.java
        │   └── HttpMethodFinding.java
        └── version/
            ├── OutdatedFrontendLibsCheck.java
            └── OutdatedLibraryFinding.java
```

## Prerequisites

- **JDK 25** (or JDK 21+ with `--enable-preview` if compiling `Main.java`, which uses an unnamed-class `void main(String[] args)` entry point).
- No third-party libraries or build tools are required.

## Building and Running

From the repository root:

```bash
javac -d out $(find src -name "*.java")
java -cp out Main https://example.com
```

On Windows PowerShell:

```powershell
$files = Get-ChildItem -Recurse -Filter *.java -Path src | ForEach-Object { $_.FullName }
javac -d out $files
java -cp out Main https://example.com
```

You can also open the project directly in IntelliJ IDEA using the existing `Needle.iml` module configuration.

## Usage

Because `HttpScan` is still a stub, checks are currently instantiated and run individually with a shared `Network` instance:

```java
Network network = new Network().setTimeout(Duration.ofSeconds(10));

SecurityHeadersCheck headersCheck = new SecurityHeadersCheck(network);
List<HeaderFinding> headerFindings = headersCheck.run("https://example.com");
headerFindings.forEach(System.out::println);

DirectoryListingCheck dirCheck = new DirectoryListingCheck(network);
List<DirectoryListingFinding> dirFindings = dirCheck.run(
        "https://example.com",
        List.of("/admin", "/backup", "/uploads", "/static", "/assets")
);
dirFindings.forEach(System.out::println);
```

`Network` disables automatic redirect following (`HttpClient.Redirect.NEVER`) so checks such as `HttpsEnforcementCheck` can inspect raw redirect responses directly.

## Contributing

Contributions are welcome. Areas where help is immediately useful include:

- Implementing the scan methods in `scan.HttpScan` and returning aggregated results.
- Adding a TLS/SSL certificate health check.
- Expanding `OutdatedFrontendLibsCheck` library coverage or loading version baselines from configuration.
- Adding a CLI argument parser in `Main.java` to select specific checks or output formats (e.g., JSON).
- Writing unit tests with a local mock HTTP server (`com.sun.net.httpserver.HttpServer`).

### Adding a New Check

1. Create a subpackage under `src/checks/http/<topic>/` (or `src/checks/<protocol>/<topic>/`).
2. Add a `<Topic>Finding` class with a `Severity` enum, public final fields for structured evidence, and a readable `toString()` method.
3. Add a `<Topic>Check` class that takes `Network` in its constructor and exposes a `run(String targetUrl, ...)` method returning a finding or an unmodifiable `List<Finding>`.
4. Handle failed `HttpResult` responses (`!result.ok`) gracefully without throwing unhandled exceptions.
5. Keep dependencies limited to the JDK standard library unless there is a strong reason to introduce an external library.

### Submitting Changes

1. Fork the repository and create a branch from `main`.
2. Keep commits focused and verify the project compiles cleanly with `javac` before opening a pull request.
3. Describe what your change tests or modifies, and note any edge cases or limitations.
