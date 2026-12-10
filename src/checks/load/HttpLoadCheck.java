package checks.load;

import network.Network;
import network.http.HttpResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class HttpLoadCheck {

    private static final int MAX_CONCURRENCY = 32;
    private static final int MAX_REQUESTS = 1000;

    private final Network network;

    public HttpLoadCheck(Network network) {
        this.network = network;
    }

    public LoadReport run(String targetUrl, int totalRequests, int concurrency) {
        int clampedRequests = Math.clamp(totalRequests, 1, MAX_REQUESTS);
        int clampedWorkers = Math.max(1, Math.min(concurrency, Math.min(MAX_CONCURRENCY, clampedRequests)));

        ExecutorService pool = Executors.newFixedThreadPool(clampedWorkers);
        AtomicInteger okCount = new AtomicInteger(0);
        AtomicInteger errCount = new AtomicInteger(0);
        AtomicLong latencySumNs = new AtomicLong(0);
        AtomicLong minLatencyNs = new AtomicLong(Long.MAX_VALUE);
        AtomicLong maxLatencyNs = new AtomicLong(0);
        Map<Integer, Integer> statusCounts = new ConcurrentHashMap<>();

        List<Callable<Void>> tasks = new ArrayList<>(clampedRequests);
        for (int i = 0; i < clampedRequests; i++) {
            tasks.add(() -> {
                long startNs = System.nanoTime();
                HttpResult res = network.get(targetUrl);
                long elapsedNs = System.nanoTime() - startNs;

                latencySumNs.addAndGet(elapsedNs);
                minLatencyNs.accumulateAndGet(elapsedNs, Math::min);
                maxLatencyNs.accumulateAndGet(elapsedNs, Math::max);

                if (res != null && res.ok) {
                    okCount.incrementAndGet();
                    statusCounts.merge(res.statusCode, 1, Integer::sum);
                } else {
                    errCount.incrementAndGet();
                }
                return null;
            });
        }

        long wallStartNs = System.nanoTime();
        try {
            List<Future<Void>> futures = pool.invokeAll(tasks);
            for (Future<Void> f : futures) {
                try {
                    f.get();
                } catch (ExecutionException e) {
                    errCount.incrementAndGet();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            pool.shutdown();
        }

        long elapsedMs = Math.max(1L, (System.nanoTime() - wallStartNs) / 1_000_000L);
        double rps = (clampedRequests * 1000.0) / elapsedMs;
        double avgMs = (latencySumNs.get() / 1_000_000.0) / clampedRequests;
        long minMs = (minLatencyNs.get() == Long.MAX_VALUE) ? 0L : (minLatencyNs.get() / 1_000_000L);
        long maxMs = maxLatencyNs.get() / 1_000_000L;

        return new LoadReport(
                targetUrl,
                clampedRequests,
                okCount.get(),
                errCount.get(),
                clampedWorkers,
                elapsedMs,
                rps,
                avgMs,
                minMs,
                maxMs,
                statusCounts
        );
    }
}