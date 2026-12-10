package scan;

import checks.load.HttpLoadCheck;
import checks.load.LoadReport;
import network.Network;

public class LoadScan {

    private static final int DEFAULT_REQUESTS = 50;
    private static final int DEFAULT_CONCURRENCY = 8;

    private final String url;
    private final Network network;
    private final int totalRequests;
    private final int concurrency;

    public LoadScan(String url, Network network) {
        this(url, network, DEFAULT_REQUESTS, DEFAULT_CONCURRENCY);
    }

    public LoadScan(String url, Network network, int totalRequests, int concurrency) {
        this.url = url;
        this.network = network;
        this.totalRequests = totalRequests;
        this.concurrency = concurrency;
    }

    public void runAllScan() {
        runHttpLoadScan();
    }

    public void runHttpLoadScan() {
        HttpLoadCheck check = new HttpLoadCheck(network);
        LoadReport report = check.run(url, totalRequests, concurrency);
        System.out.println(report);
    }
}