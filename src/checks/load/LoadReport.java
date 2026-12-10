package checks.load;

import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

public class LoadReport {

    public final String targetUrl;
    public final int totalRequests;
    public final int successCount;
    public final int failureCount;
    public final int concurrency;
    public final long elapsedMs;
    public final double requestsPerSecond;
    public final double avgLatencyMs;
    public final long minLatencyMs;
    public final long maxLatencyMs;
    public final Map<Integer, Integer> statusCounts;

    public LoadReport(
            String targetUrl,
            int totalRequests,
            int successCount,
            int failureCount,
            int concurrency,
            long elapsedMs,
            double requestsPerSecond,
            double avgLatencyMs,
            long minLatencyMs,
            long maxLatencyMs,
            Map<Integer, Integer> statusCounts
    ) {
        this.targetUrl = targetUrl;
        this.totalRequests = totalRequests;
        this.successCount = successCount;
        this.failureCount = failureCount;
        this.concurrency = concurrency;
        this.elapsedMs = elapsedMs;
        this.requestsPerSecond = requestsPerSecond;
        this.avgLatencyMs = avgLatencyMs;
        this.minLatencyMs = minLatencyMs;
        this.maxLatencyMs = maxLatencyMs;
        this.statusCounts = Collections.unmodifiableMap(new TreeMap<>(statusCounts));
    }

    @Override
    public String toString() {
        return String.format(
                "LoadReport{url=%s, reqs=%d (ok=%d, err=%d), workers=%d, time=%dms, rps=%.2f, avg=%.2fms, min=%dms, max=%dms, statuses=%s}",
                targetUrl, totalRequests, successCount, failureCount, concurrency,
                elapsedMs, requestsPerSecond, avgLatencyMs, minLatencyMs, maxLatencyMs, statusCounts
        );
    }
}