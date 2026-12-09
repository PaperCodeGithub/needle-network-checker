package scan;

import network.Network;

import java.util.List;

public class HttpScan {

    private static final List<String> DEFAULT_DIRS = List.of(
            "/admin", "/backup", "/backups", "/uploads", "/static", "/assets", "/.git"
    );

    private String url;
    private Network network;
    private final List<String> directories;

    public HttpScan(String url, Network network) {
        this(url, network, DEFAULT_DIRS);
    }

    public HttpScan(String url, Network network, List<String> directories) {
        this.url = url;
        this.network = network;
        this.directories = (directories == null || directories.isEmpty()) ? DEFAULT_DIRS : directories;
    }

    public void runAllScan(){}
    public void runCORScan(){}
    public void runHeaderScan(){}
    public void runInfoScan(){}
    public void runHttpEnforcement(){}
    public void runDirectoryListing(){}
    public void runHttpUnsafeMethod(){}
    public void runFrontendOutdatedScan(){}

}
