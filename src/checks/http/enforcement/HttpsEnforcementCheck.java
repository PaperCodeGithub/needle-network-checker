package checks.http.enforcement;

import network.Network;
import network.http.HttpResult;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class HttpsEnforcementCheck {
    private final Network network;

    public HttpsEnforcementCheck(Network network) {
        this.network = network;
    }

    public HttpsEnforcementFinding run(String targetUrl) {
        String httpUrl = toHttpUrl(targetUrl);
        if (httpUrl == null) {
            return new HttpsEnforcementFinding(
                    targetUrl,
                    HttpsEnforcementFinding.Status.UNREACHABLE,
                    -1,
                    null,
                    "Invalid URL provided: " + targetUrl
            );
        }

        HttpResult result = network.get(httpUrl);
        if (!result.ok) {
            return new HttpsEnforcementFinding(
                    httpUrl,
                    HttpsEnforcementFinding.Status.UNREACHABLE,
                    -1,
                    null,
                    "HTTP request failed (" + result.failureType + "): " + result.failureMessage
            );
        }

        String location = firstHeaderIgnoreCase(result.headers, "location");

        boolean isRedirect = result.statusCode == 301
                || result.statusCode == 302
                || result.statusCode == 307
                || result.statusCode == 308;

        if (isRedirect && location != null && location.trim().toLowerCase(Locale.ROOT).startsWith("https://")){
            boolean permanent = (result.statusCode == 301 || result.statusCode == 308);
            return new HttpsEnforcementFinding(
                    httpUrl,
                    permanent
                            ? HttpsEnforcementFinding.Status.ENFORCED
                            : HttpsEnforcementFinding.Status.WEAK_REDIRECT,
                    result.statusCode,
                    location,
                    permanent
                            ? "Plain HTTP permanently redirects to HTTPS."
                            : "Plain HTTP redirects to HTTPS using temporary status " + result.statusCode + " (301/308 is preferred)."
            );
        }

        return new HttpsEnforcementFinding(
                httpUrl,
                HttpsEnforcementFinding.Status.NOT_ENFORCED,
                result.statusCode,
                location,
                "Plain HTTP did not redirect cleanly to an https:// URL."
        );
    }


    private String toHttpUrl(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl.trim());
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return null;
            }
            int port = uri.getPort();
            int targetPort = (port == 443 || port == 80) ? -1 : port;

            String rawPath = uri.getRawPath();
            String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
            String query = uri.getRawQuery();

            URI httpUri = new URI(
                    "http",
                    uri.getRawUserInfo(),
                    host,
                    targetPort,
                    path,
                    query,
                    null
            );
            return httpUri.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private String firstHeaderIgnoreCase(Map<String, List<String>> headers, String targetKey) {
        if (headers == null) {
            return null;
        }
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(targetKey)) {
                List<String> values = entry.getValue();
                if (values != null && !values.isEmpty()) {
                    return values.get(0);
                }
            }
        }
        return null;
    }
}
