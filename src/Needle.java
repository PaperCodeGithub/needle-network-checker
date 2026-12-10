import network.Network;
import scan.HttpScan;
import scan.LoadScan;
import scan.VulnScan;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;

private static final Path CONFIG_DIR = Paths.get(".needle");
private static final Path CONFIG_FILE = CONFIG_DIR.resolve("config.properties");
private static final Path REPORT_FILE = CONFIG_DIR.resolve("report.log");
private static final String VERSION = "0.1.0";
private static final String DEFAULT_TIMEOUT = "5000"; // milliseconds
private static final int DEFAULT_LOAD_REQUESTS = 50;
private static final int DEFAULT_LOAD_CONCURRENCY = 8;

void main(String[] args) {
    if (args.length == 0) {
        printHelp();
        return;
    }

    String command = args[0];
    String[] rest = Arrays.copyOfRange(args, 1, args.length);

    switch (command) {
        case "init" -> runInit();
        case "set" -> runSet(rest);
        case "scan" -> runScan(rest);
        case "status" -> runStatus();
        case "reset" -> runReset(rest);
        case "--help", "-h", "help" -> printHelp();
        case "--version", "-v", "version" -> IO.println("needle v" + VERSION);
        default -> {
            IO.println("Unknown command: " + command);
            printHelp();
        }
    }
}

private static void runInit() {
    try {
        if (Files.exists(CONFIG_FILE)) {
            IO.println("needle is already initialized at " + CONFIG_FILE.toAbsolutePath());
            return;
        }
        Files.createDirectories(CONFIG_DIR);
        if (!Files.exists(REPORT_FILE)) {
            Files.createFile(REPORT_FILE);
        }
        Properties props = new Properties();
        props.setProperty("url", "");
        props.setProperty("timeout", DEFAULT_TIMEOUT);
        props.setProperty("lastScanAt", "never");
        writeConfig(props);
        IO.println("Initialized needle at " + CONFIG_DIR.toAbsolutePath());
    } catch (IOException e) {
        IO.println("Failed to initialize: " + e.getMessage());
    }
}

private static void runSet(String[] rest) {
    if (rest.length < 2) {
        IO.println("Usage: needle set <url|timeout> <value>");
        return;
    }
    Properties props = loadConfigOrFail();
    if (props == null) return;

    String key = rest[0];
    String value = rest[1];

    switch (key) {
        case "url" -> props.setProperty("url", value.trim());
        case "timeout" -> {
            try {
                int ms = Integer.parseInt(value.trim());
                if (ms <= 0) throw new NumberFormatException();
                props.setProperty("timeout", String.valueOf(ms));
            } catch (NumberFormatException e) {
                IO.println("timeout must be a positive integer (milliseconds). Got: " + value);
                return;
            }
        }
        default -> {
            IO.println("Unknown setting: " + key + ". Valid keys: url, timeout");
            return;
        }
    }
    writeConfig(props);
    IO.println("Set " + key + " = " + value.trim());
}

private static void runScan(String[] rest) {
    Properties props = loadConfigOrFail();
    if (props == null) return;

    String url = props.getProperty("url", "").trim();
    if (url.isBlank()) {
        IO.println("No URL configured. Run: needle set url \"https://example.com\"");
        return;
    }

    int timeoutMs;
    try {
        timeoutMs = Integer.parseInt(props.getProperty("timeout", DEFAULT_TIMEOUT).trim());
        if (timeoutMs <= 0) timeoutMs = Integer.parseInt(DEFAULT_TIMEOUT);
    } catch (NumberFormatException e) {
        timeoutMs = Integer.parseInt(DEFAULT_TIMEOUT);
    }

    Set<String> flags = new HashSet<>(Arrays.asList(rest));
    boolean hasLoad = flags.contains("--load");
    int loadRequests = DEFAULT_LOAD_REQUESTS;
    int loadConcurrency = DEFAULT_LOAD_CONCURRENCY;

    if (hasLoad) {
        int[] parsedLoad = parseLoadArgs(rest, DEFAULT_LOAD_REQUESTS, DEFAULT_LOAD_CONCURRENCY);
        loadRequests = parsedLoad[0];
        loadConcurrency = parsedLoad[1];
    }

    Network network = new Network().setTimeout(Duration.ofMillis(timeoutMs));
    HttpScan httpScan = new HttpScan(url, network);
    VulnScan vulnScan = new VulnScan(url, network);

    String timestamp = Instant.now().toString();
    String capturedOutput = captureScanOutput(url, timeoutMs, flags, hasLoad, loadRequests, loadConcurrency, network, httpScan, vulnScan);

    IO.print(capturedOutput);
    appendReport(timestamp, url, capturedOutput);

    props.setProperty("lastScanAt", timestamp);
    writeConfig(props);
}

private static String captureScanOutput(
        String url,
        int timeoutMs,
        Set<String> flags,
        boolean hasLoad,
        int loadRequests,
        int loadConcurrency,
        Network network,
        HttpScan httpScan,
        VulnScan vulnScan
) {
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    PrintStream originalOut = System.out;
    PrintStream teeOut = new PrintStream(buffer, true, StandardCharsets.UTF_8);

    try {
        System.setOut(teeOut);

        boolean hasVuln = flags.contains("--vuln")
                || flags.contains("--sqli")
                || flags.contains("--redirect")
                || flags.contains("--xss");

        boolean hasHttpSpecific = flags.contains("--headers")
                || flags.contains("--cors")
                || flags.contains("--infoleak")
                || flags.contains("--https")
                || flags.contains("--methods")
                || flags.contains("--listing")
                || flags.contains("--outdated");

        if (flags.isEmpty()) {
            IO.println("Running quick scan on " + url + " ...");
            httpScan.runHeaderScan();
            httpScan.runHttpEnforcement();
            return buffer.toString(StandardCharsets.UTF_8);
        }

        if (flags.contains("--all")) {
            IO.println("Running full scan on " + url + " ...");
            httpScan.runAllScan();
            vulnScan.runAllScan();
            new LoadScan(url, network, loadRequests, loadConcurrency).runAllScan();
            return buffer.toString(StandardCharsets.UTF_8);
        }

        if (hasHttpSpecific) {
            IO.println("Running selected HTTP checks on " + url + " ...");
            if (flags.contains("--headers")) httpScan.runHeaderScan();
            if (flags.contains("--cors")) httpScan.runCORScan();
            if (flags.contains("--infoleak")) httpScan.runInfoScan();
            if (flags.contains("--https")) httpScan.runHttpEnforcement();
            if (flags.contains("--methods")) httpScan.runHttpUnsafeMethod();
            if (flags.contains("--listing")) httpScan.runDirectoryListing();
            if (flags.contains("--outdated")) httpScan.runFrontendOutdatedScan();
        }

        if (hasVuln) {
            IO.println("Running vulnerability checks on " + url + " ...");
            boolean sqli = flags.contains("--sqli");
            boolean redirect = flags.contains("--redirect");
            boolean xss = flags.contains("--xss");
            boolean specificVuln = sqli || redirect || xss;

            if (!specificVuln) {
                vulnScan.runAllScan();
            } else {
                if (sqli) vulnScan.runSqlInjectionScan();
                if (redirect) vulnScan.runOpenRedirectScan();
                if (xss) vulnScan.runReflectedXssScan();
            }
        }

        if (hasLoad) {
            IO.println("Running load test on " + url + " (requests=" + loadRequests + ", concurrency=" + loadConcurrency + ", timeout=" + timeoutMs + "ms) ...");
            new LoadScan(url, network, loadRequests, loadConcurrency).runAllScan();
        }

        if (!hasHttpSpecific && !hasVuln && !hasLoad) {
            IO.println("Unknown scan flags: " + flags);
        }
    } finally {
        System.setOut(originalOut);
        teeOut.close();
    }

    return buffer.toString(StandardCharsets.UTF_8);
}

private static int[] parseLoadArgs(String[] args, int defaultRequests, int defaultConcurrency) {
    int reqs = defaultRequests;
    int conc = defaultConcurrency;
    for (int i = 0; i < args.length; i++) {
        if ("--load".equals(args[i])) {
            if (i + 1 < args.length && isPositiveInt(args[i + 1])) {
                reqs = Integer.parseInt(args[++i].trim());
            }
            if (i + 1 < args.length && isPositiveInt(args[i + 1])) {
                conc = Integer.parseInt(args[++i].trim());
            }
            break;
        }
    }
    return new int[]{reqs, conc};
}

private static boolean isPositiveInt(String s) {
    try {
        return Integer.parseInt(s.trim()) > 0;
    } catch (NumberFormatException e) {
        return false;
    }
}

private static void runStatus() {
    Properties props = loadConfigOrFail();
    if (props == null) return;

    String url = props.getProperty("url", "").trim();
    String lastScanAt = props.getProperty("lastScanAt", "never").trim();
    String timeout = props.getProperty("timeout", DEFAULT_TIMEOUT).trim();

    IO.println("=== Needle Status ===");
    IO.println("Config Path : " + CONFIG_FILE.toAbsolutePath());
    IO.println("Target URL  : " + (url.isEmpty() ? "<not set>" : url));
    IO.println("Timeout (ms): " + timeout);
    IO.println("Last Scan   : " + lastScanAt);
    IO.println("Report File : " + REPORT_FILE.toAbsolutePath());
    IO.println("=====================");
    IO.println("");
    IO.println("--- Saved Scan Report ---");

    if (!Files.exists(REPORT_FILE)) {
        IO.println("No scan reports recorded yet.");
        IO.println("-------------------------");
        return;
    }

    try {
        var lines = Files.readAllLines(REPORT_FILE, StandardCharsets.UTF_8);
        boolean hasContent = lines.stream().anyMatch(line -> !line.isBlank());
        if (!hasContent) {
            IO.println("No scan reports recorded yet.");
        } else {
            for (String line : lines) {
                System.out.println(line);
            }
        }
    } catch (IOException e) {
        IO.println("Failed to read report file: " + e.getMessage());
    }

    IO.println("-------------------------");
}

private static void runReset(String[] rest) {
    Properties props = loadConfigOrFail();
    if (props == null) return;

    if (rest.length == 0) {
        props.setProperty("url", "");
        props.setProperty("timeout", DEFAULT_TIMEOUT);
        props.setProperty("lastScanAt", "never");
        writeConfig(props);
        clearReport();
        IO.println("Reset url, timeout, and report history.");
        return;
    }

    for (String flag : rest) {
        switch (flag) {
            case "--url" -> props.setProperty("url", "");
            case "--timeout" -> props.setProperty("timeout", DEFAULT_TIMEOUT);
            case "--report" -> clearReport();
            default -> IO.println("Unknown reset flag: " + flag);
        }
    }
    writeConfig(props);
    IO.println("Reset complete.");
}

private static void appendReport(String timestamp, String url, String scanOutput) {
    try {
        Files.createDirectories(CONFIG_DIR);
        String entry = System.lineSeparator()
                + "--- [" + timestamp + "] URL: " + url + " ---" + System.lineSeparator()
                + scanOutput;
        Files.writeString(
                REPORT_FILE,
                entry,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );
    } catch (IOException e) {
        IO.println("Warning: failed to write report log: " + e.getMessage());
    }
}

private static void clearReport() {
    try {
        Files.createDirectories(CONFIG_DIR);
        Files.writeString(REPORT_FILE, "", StandardCharsets.UTF_8);
    } catch (IOException e) {
        IO.println("Warning: failed to clear report log: " + e.getMessage());
    }
}

private static Properties loadConfigOrFail() {
    if (!Files.exists(CONFIG_FILE)) {
        IO.println("needle is not initialized in this directory. Run: needle init");
        return null;
    }
    Properties props = new Properties();
    try (var in = Files.newInputStream(CONFIG_FILE)) {
        props.load(in);
    } catch (IOException e) {
        IO.println("Failed to read config: " + e.getMessage());
        return null;
    }
    return props;
}

private static void writeConfig(Properties props) {
    try {
        Files.createDirectories(CONFIG_DIR);
        try (var out = Files.newOutputStream(CONFIG_FILE)) {
            props.store(out, "needle project config");
        }
    } catch (IOException e) {
        IO.println("Failed to save config: " + e.getMessage());
    }
}

private static void printHelp() {
    IO.println("""
            needle - lightweight HTTP & web security scanner

            Usage:
              needle init                              Create ./.needle/config.properties and report.log
              needle set url <url>                      Set target URL for current directory
              needle set timeout <ms>                    Set request timeout in milliseconds
              needle status                            Show current URL, last scan timestamp, and reports
              needle scan                              Run quick scan (headers + HTTPS enforcement)
              needle scan --all                        Run HTTP, vulnerability, and load checks
              needle scan --headers --cors ...         Run specific HTTP checks:
                                                          --headers --cors --infoleak --https
                                                          --methods --listing --outdated
              needle scan --vuln                       Run all vulnerability checks
              needle scan --vuln --sqli --redirect     Run specific vuln checks (--sqli, --redirect, --xss)
              needle scan --load [requests] [workers]  Run load test (e.g. needle scan --load 5000 32)
              needle reset [--url|--timeout|--report]  Reset config or report history
              needle --help                            Show this help
              needle --version                         Show version
            """);
}