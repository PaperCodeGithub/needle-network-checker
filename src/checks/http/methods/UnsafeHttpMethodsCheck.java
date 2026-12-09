package checks.http.methods;

import network.Network;
import network.http.HttpResult;

import java.util.*;

public class UnsafeHttpMethodsCheck {
    private static final List<String> RISKY_METHODS = List.of("TRACE", "PUT", "DELETE");

    private final Network network;

    public UnsafeHttpMethodsCheck(Network network) {
        this.network = network;
    }

    public List<HttpMethodFinding> run(String targetUrl) {
        List<HttpMethodFinding> findings = new ArrayList<>();
        Set<String> advertisedMethods = new LinkedHashSet<>();

        HttpResult optionsRes = network.request("OPTIONS", targetUrl, null, null);
        if (optionsRes.ok) {
            String allowHeader = firstHeaderIgnoreCase(optionsRes.headers, "allow");
            if (allowHeader != null && !allowHeader.isBlank()) {
                for (String token : allowHeader.split(",")) {
                    String m = token.trim().toUpperCase(Locale.ROOT);
                    if (!m.isEmpty()) {
                        advertisedMethods.add(m);
                    }
                }
            }
        }

        HttpResult traceRes = network.request("TRACE", targetUrl, null, null);
        if (traceRes.ok && traceRes.statusCode == 200) {
            findings.add(new HttpMethodFinding(
                    "TRACE",
                    HttpMethodFinding.Severity.MEDIUM,
                    traceRes.statusCode,
                    "TRACE method returned 200 OK; request echoing is enabled."
            ));
        }

        for (String method : List.of("PUT", "DELETE")) {
            if (advertisedMethods.contains(method)) {
                findings.add(new HttpMethodFinding(
                        method,
                        HttpMethodFinding.Severity.MEDIUM,
                        optionsRes.statusCode,
                        method + " is advertised in the Allow header; verify authentication and authorization."
                ));
            }

            HttpResult probeRes = network.request(method, targetUrl, null, null);
            if (probeRes.ok && !isRejectedMethodStatus(probeRes.statusCode)) {
                findings.add(new HttpMethodFinding(
                        method,
                        HttpMethodFinding.Severity.LOW,
                        probeRes.statusCode,
                        method + " returned status " + probeRes.statusCode + " instead of being rejected (405/501/403/401); review route permissions."
                ));
            }
        }

        for (String advertised : advertisedMethods) {
            if (RISKY_METHODS.contains(advertised)) {
                continue;
            }
            if ("TRACK".equals(advertised) || "CONNECT".equals(advertised)) {
                findings.add(new HttpMethodFinding(
                        advertised,
                        HttpMethodFinding.Severity.MEDIUM,
                        optionsRes.statusCode,
                        advertised + " appears in the Allow header."
                ));
            }
        }

        return Collections.unmodifiableList(findings);
    }

    private boolean isRejectedMethodStatus(int statusCode) {
        return statusCode == 405 || statusCode == 501 || statusCode == 404 || statusCode == 403 || statusCode == 401;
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
