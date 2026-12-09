package network;

import network.http.HttpResult;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;

public class Network {

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private Duration requestTimeout = Duration.ofSeconds(5);

    public Network setTimeout(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout must not be null");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.requestTimeout = timeout;
        return this;
    }

    public HttpResult get(String url) {
        return request("GET", url, null, null);
    }

    public HttpResult get(String url, Map<String, String> headers) {
        return request("GET", url, null, headers);
    }

    public HttpResult post(String url, String body, Map<String, String> headers) {
        return request("POST", url, body, headers);
    }

    public HttpResult put(String url, String body, Map<String, String> headers) {
        return request("PUT", url, body, headers);
    }

    public HttpResult delete(String url, Map<String, String> headers) {
        return request("DELETE", url, null, headers);
    }

    public HttpResult request(String method, String url, String body, Map<String, String> headers) {
        Objects.requireNonNull(method, "method must not be null");
        Objects.requireNonNull(url, "url must not be null");

        long start = System.nanoTime();
        try {
            URI uri = URI.create(url);
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(uri)
                    .timeout(requestTimeout);

            if (headers != null) {
                for (Map.Entry<String, String> entry : headers.entrySet()) {
                    if (entry.getKey() != null && entry.getValue() != null) {
                        builder.header(entry.getKey(), entry.getValue());
                    }
                }
            }

            HttpRequest.BodyPublisher publisher = (body == null)
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(body);

            builder.method(method.toUpperCase(), publisher);

            HttpResponse<String> response = CLIENT.send(
                    builder.build(),
                    HttpResponse.BodyHandlers.ofString()
            );

            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            return HttpResult.success(response, elapsedMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            return HttpResult.failure("InterruptedException", e.getMessage(), elapsedMs);
        } catch (IOException | IllegalArgumentException e) {
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            String cause = (e.getCause() != null)
                    ? e.getCause().getClass().getSimpleName()
                    : e.getClass().getSimpleName();
            return HttpResult.failure(cause, e.getMessage(), elapsedMs);
        }
    }
}