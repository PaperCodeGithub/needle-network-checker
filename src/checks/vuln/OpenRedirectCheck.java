package checks.vuln;

import network.Network;
import network.http.HttpResult;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class OpenRedirectCheck {
    private static final String CANARY_URL = "https://example.org/needle-redirect-check";
    private static final String CANARY_HOST = "example.org";

    private static final List<String> COMMON_REDIRECT_PARAMS = List.of(
            "next", "url", "redirect", "redirect_uri", "return", "return_to", "returnTo", "dest", "destination", "go"
    );

    private final Network network;

    public OpenRedirectCheck(Network network) {
        this.network = network;
    }

    public List<VulnFinding> run(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            return List.of();
        }

        List<String> paramsToTest = extractQueryParamNames(targetUrl);
        if (paramsToTest.isEmpty()) {
            paramsToTest = COMMON_REDIRECT_PARAMS;
        }

        List<VulnFinding> findings = new ArrayList<>();

        for (String param : paramsToTest) {
            String probeUrl = replaceOrAppendQueryParam(targetUrl, param, CANARY_URL);
            HttpResult res = network.get(probeUrl);
            if (!res.ok || res.headers == null) {
                continue;
            }

            String location = getHeaderCaseInsensitive(res.headers, "Location");
            if (location == null || location.isBlank()) {
                continue;
            }

            if (pointsToCanaryHost(location, targetUrl)) {
                findings.add(new VulnFinding(
                        "OPEN_REDIRECT",
                        param,
                        CANARY_URL,
                        "Location: " + location,
                        VulnFinding.Severity.MEDIUM,
                        "Server returned a redirect Location pointing to an external canary host."
                ));
            }
        }

        return Collections.unmodifiableList(findings);
    }

    private List<String> extractQueryParamNames(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            String query = uri.getRawQuery();
            if (query == null || query.isBlank()) {
                return List.of();
            }
            Map<String, Boolean> unique = new LinkedHashMap<>();
            for (String pair : query.split("&")) {
                int eq = pair.indexOf('=');
                String key = (eq >= 0) ? pair.substring(0, eq) : pair;
                String decoded = URLDecoder.decode(key, StandardCharsets.UTF_8).trim();
                if (!decoded.isEmpty()) {
                    unique.putIfAbsent(decoded, Boolean.TRUE);
                }
            }
            return new ArrayList<>(unique.keySet());
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    private String replaceOrAppendQueryParam(String rawUrl, String param, String value) {
        String encodedKey = URLEncoder.encode(param, StandardCharsets.UTF_8);
        String encodedVal = URLEncoder.encode(value, StandardCharsets.UTF_8);
        String newPair = encodedKey + "=" + encodedVal;

        int hashIdx = rawUrl.indexOf('#');
        String fragment = (hashIdx >= 0) ? rawUrl.substring(hashIdx) : "";
        String withoutFragment = (hashIdx >= 0) ? rawUrl.substring(0, hashIdx) : rawUrl;

        int qIdx = withoutFragment.indexOf('?');
        if (qIdx < 0) {
            return withoutFragment + "?" + newPair + fragment;
        }

        String base = withoutFragment.substring(0, qIdx + 1);
        String query = withoutFragment.substring(qIdx + 1);
        String[] parts = query.split("&");
        boolean replaced = false;
        List<String> updated = new ArrayList<>();

        for (String part : parts) {
            int eq = part.indexOf('=');
            String k = (eq >= 0) ? part.substring(0, eq) : part;
            String decodedK = URLDecoder.decode(k, StandardCharsets.UTF_8);
            if (decodedK.equalsIgnoreCase(param)) {
                updated.add(newPair);
                replaced = true;
            } else if (!part.isEmpty()) {
                updated.add(part);
            }
        }

        if (!replaced) {
            updated.add(newPair);
        }

        return base + String.join("&", updated) + fragment;
    }

    private String getHeaderCaseInsensitive(Map<String, List<String>> headers, String name) {
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
                List<String> vals = entry.getValue();
                if (vals != null && !vals.isEmpty()) {
                    return vals.get(0);
                }
            }
        }
        return null;
    }

    private boolean pointsToCanaryHost(String location, String originalUrl) {
        try {
            URI base = URI.create(originalUrl);
            URI resolved = base.resolve(location.trim());
            String host = resolved.getHost();
            if (host == null) {
                return false;
            }
            String lowerHost = host.toLowerCase(Locale.ROOT);
            return lowerHost.equals(CANARY_HOST) || lowerHost.endsWith("." + CANARY_HOST);
        } catch (IllegalArgumentException e) {
            return location.toLowerCase(Locale.ROOT).contains(CANARY_HOST);
        }
    }
}
