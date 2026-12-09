import network.Network;
import scan.HttpScan;

private static final Path CONFIG_DIR = Paths.get(System.getProperty("user.home"), ".needle");
private static final Path CONFIG_FILE = CONFIG_DIR.resolve("config.properties");
private static final String VERSION = "0.1.0";
private static final String DEFAULT_TIMEOUT = "5000"; // milliseconds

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
            IO.println("needle is already initialized at " + CONFIG_FILE);
            return;
        }
        Files.createDirectories(CONFIG_DIR);
        Properties props = new Properties();
        props.setProperty("url", "");
        props.setProperty("timeout", DEFAULT_TIMEOUT);
        writeConfig(props);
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
        case "url" -> props.setProperty("url", value);
        case "timeout" -> {
            try {
                int ms = Integer.parseInt(value);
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
    IO.println("Set " + key + " = " + value);
}


private static void runScan(String[] rest) {
    Properties props = loadConfigOrFail();
    if (props == null) return;

    String url = props.getProperty("url", "");
    if (url.isBlank()) {
        IO.println("No URL configured. Run: needle set url \"https://example.com\"");
        return;
    }
    int timeoutMs = Integer.parseInt(props.getProperty("timeout", DEFAULT_TIMEOUT));

    Network network = new Network().setTimeout(Duration.ofMillis(timeoutMs));
    HttpScan scan = new HttpScan(url, network);

    Set<String> flags = new HashSet<>(Arrays.asList(rest));

    if (flags.isEmpty()) {
        IO.println("Running quick scan on " + url + " ...");
        scan.runHeaderScan();
        scan.runHttpEnforcement();
        return;
    }

    if (flags.contains("--all")) {
        IO.println("Running full scan on " + url + " ...");
        scan.runAllScan();
        return;
    }

    IO.println("Running selected checks on " + url + " ...");
    if (flags.contains("--headers")) scan.runHeaderScan();
    if (flags.contains("--cors")) scan.runCORScan();
    if (flags.contains("--infoleak")) scan.runInfoScan();
    if (flags.contains("--https")) scan.runHttpEnforcement();
    if (flags.contains("--methods")) scan.runHttpUnsafeMethod();
    if (flags.contains("--listing")) scan.runDirectoryListing();
    if (flags.contains("--outdated")) scan.runFrontendOutdatedScan();
}


private static void runReset(String[] rest) {
    Properties props = loadConfigOrFail();
    if (props == null) return;

    if (rest.length == 0) {
        props.setProperty("url", "");
        props.setProperty("timeout", DEFAULT_TIMEOUT);
        writeConfig(props);
        IO.println("Reset url and timeout to defaults.");
        return;
    }

    for (String flag : rest) {
        switch (flag) {
            case "--url" -> props.setProperty("url", "");
            case "--timeout" -> props.setProperty("timeout", DEFAULT_TIMEOUT);
            default -> IO.println("Unknown reset flag: " + flag);
        }
    }
    writeConfig(props);
    IO.println("Reset complete.");
}


private static Properties loadConfigOrFail() {
    if (!Files.exists(CONFIG_FILE)) {
        IO.println("needle is not initialized. Run: needle init");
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
    try (var out = Files.newOutputStream(CONFIG_FILE)) {
        props.store(out, "needle config");
    } catch (IOException e) {
        IO.println("Failed to save config: " + e.getMessage());
    }
}


private static void printHelp() {
    IO.println("""
            needle - lightweight HTTP vulnerability scanner
            
            Usage:
              needle init                        Create config file (~/.needle/config.properties)
              needle set url <url>                Set the target URL
              needle set timeout <ms>              Set request timeout in milliseconds
              needle scan                          Run default quick scan (headers + HTTPS enforcement)
              needle scan --all                    Run every check
              needle scan --headers --cors ...     Run specific checks:
                                                      --headers --cors --infoleak --https
                                                      --methods --listing --outdated
              needle reset                         Reset url and timeout to defaults
              needle reset --url                   Reset only the url
              needle --help                        Show this help
              needle --version                     Show version
            """);
}
