package checks.vuln;

import network.Network;
import network.http.HttpResult;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ReflectedXssCheck {
    private static final String MARKER = "needleXssProbe7391";
    private static final String PROBE_PAYLOAD = MARKER + "\"'<>";

    private static final List<String> COMMON_SEARCH_PARAMS = List.of(
            "q", "search", "query", "s", "keyword", "name", "tag", "input", "message"
    );

    private final Network network;

    public ReflectedXssCheck(Network network) {
        this.network = network;
    }

    public List<VulnFinding> run(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            return List.of();
        }

        List<String> paramsToTest = extractQueryParamNames(targetUrl);
        if (paramsToTest.isEmpty()) {
            paramsToTest = COMMON_SEARCH_PARAMS;
        }

        List<VulnFinding> findings = new ArrayList<>();

        for (String param : paramsToTest) {
            String probeUrl = replaceOrAppendQueryParam(targetUrl, param, PROBE_PAYLOAD);
            HttpResult res = network.get(probeUrl);
            if (!res.ok || res.body == null || res.body.isEmpty()) {
                continue;
            }

            String body = res.body;
            if (!body.contains(MARKER)) {
                continue;
            }

            // Check if unescaped angle brackets or quotes appear near the reflected marker
            String lowerBody = body.toLowerCase(Locale.ROOT);
            String lowerMarker = MARKER.toLowerCase(Locale.ROOT);
            int idx = lowerBody.indexOf(lowerMarker);
            int start = Math.max(0, idx - 40);
            int end = Math.min(body.length(), idx + MARKER.length() + 40);
            String snippet = body.substring(start, end);

            boolean unescapedSpecialChars = snippet.contains("<") || snippet.contains(">") || snippet.contains("\"");
            if (unescapedSpecialChars) {
                findings.add(new VulnFinding(
                        "REFLECTED_XSS_INDICATOR",
                        param,
                        PROBE_PAYLOAD,
                        snippet.replace("\n", " ").trim(),
                        VulnFinding.Severity.HIGH,
                        "Probe marker reflected with unescaped special characters (<, >, or \") in response body."
                ));
            } else {
                findings.add(new VulnFinding(
                        "REFLECTED_INPUT",
                        param,
                        PROBE_PAYLOAD,
                        snippet.replace("\n", " ").trim(),
                        VulnFinding.Severity.LOW,
                        "Input marker reflected in response without unescaped <, >, or \" characters (likely encoded/sanitized)."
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
}
