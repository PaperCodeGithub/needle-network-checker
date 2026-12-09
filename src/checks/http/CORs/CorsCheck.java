package checks.http.CORs;

import network.Network;
import network.http.HttpResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public class CorsCheck {
    private static final String PROBE_ORIGIN = "https://scanner-probe.example.invalid";

    private final Network network;

    public CorsCheck(Network network) {
        this.network = network;
    }

    public List<CorsFinding> run(String targetUrl) {
        HttpResult result = network.get(targetUrl, Map.of("Origin", PROBE_ORIGIN));
        if (!result.ok) {
            return List.of();
        }

        String acao = firstHeaderIgnoreCase(result.headers, "access-control-allow-origin");
        String acac = firstHeaderIgnoreCase(result.headers, "access-control-allow-credentials");

        if (acao == null || acao.isBlank()) {
            return List.of();
        }

        List<CorsFinding> findings = new ArrayList<>();
        String trimmedAcao = acao.trim();
        boolean credentialsTrue = acac != null && "true".equalsIgnoreCase(acac.trim());

        if (trimmedAcao.equalsIgnoreCase(PROBE_ORIGIN)) {
            if (credentialsTrue) {
                findings.add(new CorsFinding(
                        PROBE_ORIGIN,
                        CorsFinding.Severity.HIGH,
                        trimmedAcao,
                        acac.trim(),
                        "Server reflected arbitrary Origin with Access-Control-Allow-Credentials: true."
                ));
            } else {
                findings.add(new CorsFinding(
                        PROBE_ORIGIN,
                        CorsFinding.Severity.MEDIUM,
                        trimmedAcao,
                        acac,
                        "Server reflected arbitrary Origin header; verify whether sensitive data is exposed."
                ));
            }
        } else if ("*".equals(trimmedAcao)) {
            findings.add(new CorsFinding(
                    PROBE_ORIGIN,
                    CorsFinding.Severity.LOW,
                    trimmedAcao,
                    acac,
                    "Wildcard Access-Control-Allow-Origin (*) is set; ensure this endpoint does not return sensitive user data."
            ));
        }

        return Collections.unmodifiableList(findings);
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
