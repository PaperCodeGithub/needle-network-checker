package checks.vuln;

import network.Network;
import network.http.HttpResult;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class SqlInjectionCheck {
    private static final List<String> SAFE_PROBES = List.of("'", "\"", "''");

    private static final List<String> COMMON_PARAMS = List.of(
            "id", "item", "user", "category", "page", "order", "sort", "filter"
    );

    private static final List<String> SQL_ERROR_PATTERNS = List.of(
            "sql syntax",
            "you have an error in your sql syntax",
            "warning: mysql",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "postgresql query failed",
            "pg_query()",
            "sqlite3::",
            "sqlite error",
            "ora-00933",
            "ora-01756",
            "odbc sql server driver",
            "jdbc exception"
    );

    private final Network network;

    public SqlInjectionCheck(Network network) {
        this.network = network;
    }

    public List<VulnFinding> run(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            return List.of();
        }

        HttpResult baseline = network.get(targetUrl);
        int baselineStatus = baseline.ok ? baseline.statusCode : 0;
        int baselineLen = (baseline.body != null) ? baseline.body.length() : 0;

        List<String> paramsToTest = extractQueryParamNames(targetUrl);
        if (paramsToTest.isEmpty()) {
            paramsToTest = COMMON_PARAMS;
        }

        List<VulnFinding> findings = new ArrayList<>();

        for (String param : paramsToTest) {
            for (String probe : SAFE_PROBES) {
                String probeUrl = replaceOrAppendQueryParam(targetUrl, param, probe);
                HttpResult res = network.get(probeUrl);
                if (!res.ok || res.body == null) {
                    continue;
                }

                String lowerBody = res.body.toLowerCase(Locale.ROOT);
                String matchedError = findSqlError(lowerBody);
                if (matchedError != null) {
                    findings.add(new VulnFinding(
                            "SQLI_ERROR_INDICATOR",
                            param,
                            probe,
                            matchedError,
                            VulnFinding.Severity.HIGH,
                            "Database error indicator appeared in response after quote/syntax probe."
                    ));
                    break;
                }

                int currentLen = res.body.length();
                boolean statusEscalated = baselineStatus > 0 && baselineStatus < 500 && res.statusCode >= 500;
                boolean sharpLengthShift = baselineLen > 0 && Math.abs(currentLen - baselineLen) > Math.max(500, baselineLen / 2);

                if (statusEscalated || sharpLengthShift) {
                    findings.add(new VulnFinding(
                            "SQLI_BEHAVIOR_SHIFT",
                            param,
                            probe,
                            "status=" + res.statusCode + " (base=" + baselineStatus + "), len=" + currentLen + " (base=" + baselineLen + ")",
                            VulnFinding.Severity.MEDIUM,
                            "Response status or body size shifted noticeably from baseline; verify manually."
                    ));
                    break;
                }
            }
        }

        return Collections.unmodifiableList(findings);
    }

    private String findSqlError(String lowerBody) {
        for (String pattern : SQL_ERROR_PATTERNS) {
            if (lowerBody.contains(pattern)) {
                return pattern;
            }
        }
        return null;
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
