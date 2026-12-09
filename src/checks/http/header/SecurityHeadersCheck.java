package checks.http.header;

import network.Network;
import network.http.HttpResult;

import java.net.URI;
import java.util.*;

public class SecurityHeadersCheck {
    private final Network network;

    public SecurityHeadersCheck(Network network) {
        this.network = network;
    }

    public List<HeaderFinding> run(String targetUrl){
        HttpResult result = network.get(targetUrl);
        if (!result.ok){
            return List.of(new HeaderFinding(
                    "REQUEST_FAILED",
                    HeaderFinding.Severity.LOW,
                    result.failureType != null ? result.failureType : "ERROR",
                    "Could not fetch target: " + result.failureMessage
            ));
        }

        Map<String, List<String>> lowerHeaders = normalizeHeaders(result.headers);
        List<HeaderFinding> findings = new ArrayList<>();
        boolean isHttps = isHttps(targetUrl);

        checkHeaderPresent(
                lowerHeaders,
                "content-security-policy",
                "Content-Security-Policy",
                HeaderFinding.Severity.HIGH,
                findings,
                "Missing CSP leaves the site with fewer browser restrictions against script injection."
        );

        checkHeaderPresent(
                lowerHeaders,
                "x-content-type-options",
                "X-Content-Type-Options",
                HeaderFinding.Severity.MEDIUM,
                findings,
                "Missing X-Content-Type-Options allows browsers to MIME-sniff responses away from declared types."
        );

        boolean hasXfo = lowerHeaders.containsKey("x-frame-options");
        boolean hasFrameAncestors = hasCspDirective(lowerHeaders, "frame-ancestors");

        if (!hasXfo && !hasFrameAncestors) {
            findings.add(new HeaderFinding(
                    "X-Frame-Options / CSP frame-ancestors",
                    HeaderFinding.Severity.MEDIUM,
                    "MISSING",
                    "Neither X-Frame-Options nor CSP frame-ancestors is set, increasing clickjacking risk."
            ));
        }

        checkHeaderPresent(
                lowerHeaders,
                "referrer-policy",
                "Referrer-Policy",
                HeaderFinding.Severity.LOW,
                findings,
                "Missing Referrer-Policy may leak full URL paths in Referer headers on cross-origin navigation."
        );

        if (isHttps) {
            String hstsValue = firstValue(lowerHeaders, "strict-transport-security");

            if (hstsValue == null || hstsValue.isBlank()) {
                findings.add(new HeaderFinding(
                        "Strict-Transport-Security",
                        HeaderFinding.Severity.HIGH,
                        "MISSING",
                        "Missing HSTS on an HTTPS target allows downgrade or plain-HTTP connections."
                ));
            } else if (!hstsValue.toLowerCase(Locale.ROOT).contains("max-age=")) {
                findings.add(new HeaderFinding(
                        "Strict-Transport-Security",
                        HeaderFinding.Severity.MEDIUM,
                        "WEAK",
                        "HSTS header lacks a max-age directive: " + hstsValue
                ));
            }
        }

        return Collections.unmodifiableList(findings);
    }


    private void checkHeaderPresent(
            Map<String, List<String>> lowerHeaders,
            String lookupKey,
            String displayName,
            HeaderFinding.Severity severity,
            List<HeaderFinding> findings,
            String missingMessage
    ) {
        String value = firstValue(lowerHeaders, lookupKey);
        if (value == null || value.isBlank()) {
            findings.add(new HeaderFinding(displayName, severity, "MISSING", missingMessage));
        }
    }

    private boolean hasCspDirective(Map<String, List<String>> lowerHeaders, String directive) {
        List<String> cspValues = lowerHeaders.get("content-security-policy");
        if (cspValues == null) {
            return false;
        }
        String target = directive.toLowerCase(Locale.ROOT);
        for (String line : cspValues) {
            for (String part : line.split(";")) {
                String trimmed = part.trim().toLowerCase(Locale.ROOT);
                if (trimmed.equals(target) || trimmed.startsWith(target + " ")) {
                    return true;
                }
            }
        }
        return false;
    }

    private String firstValue(Map<String, List<String>> lowerHeaders, String key) {
        List<String> values = lowerHeaders.get(key);
        if (values == null || values.isEmpty()) {
            return null;
        }
        return values.get(0);
    }

    private Map<String, List<String>> normalizeHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return Collections.emptyMap();
        }

        Map<String, List<String>> normalized = new LinkedHashMap<>();

        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null) {
                String key = entry.getKey().toLowerCase(Locale.ROOT);
                List<String> existing = normalized.computeIfAbsent(key, k -> new ArrayList<>());
                if (entry.getValue() != null) {
                    existing.addAll(entry.getValue());
                }
            }
        }
        return normalized;
    }

    private boolean isHttps(String url) {
        try {
            URI uri = URI.create(url);
            return "https".equalsIgnoreCase(uri.getScheme());
        } catch (IllegalArgumentException e) {
            return url.toLowerCase(Locale.ROOT).startsWith("https://");
        }
    }
}
