package network.http;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

public class HttpResult {

    public final boolean ok;
    public final int statusCode;
    public final Map<String, List<String>> headers;
    public final String body;
    public final long elapsedMs;
    public final String failureType;
    public final String failureMessage;

    public HttpResult(boolean ok, int statusCode, Map<String, List<String>> headers, String body, long elapsedMs, String failureType, String failureMessage) {
        this.ok = ok;
        this.statusCode = statusCode;
        this.headers = headers;
        this.body = body;
        this.elapsedMs = elapsedMs;
        this.failureType = failureType;
        this.failureMessage = failureMessage;
    }

    public static HttpResult success(HttpResponse<String> r, long elapsedMs) {
        return new HttpResult(true, r.statusCode(), r.headers().map(), r.body(), elapsedMs, null, null);
    }

    public static HttpResult failure(String type, String message, long elapsedMs) {
        return new HttpResult(false, -1, null, null, elapsedMs, type, message);
    }

    public String header(String name) {
        if (headers == null) return null;
        for (var entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue().isEmpty() ? null : entry.getValue().get(0);
            }
        }
        return null;
    }

}