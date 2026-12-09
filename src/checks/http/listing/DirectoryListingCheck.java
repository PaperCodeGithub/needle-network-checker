package checks.http.listing;

import network.Network;
import network.http.HttpResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

public class DirectoryListingCheck {
    private static final List<String> INDEX_MARKERS = List.of(
            "index of /",
            "directory listing for /",
            "[to parent directory]"
    );

    private final Network network;

    public DirectoryListingCheck(Network network) {
        this.network = network;
    }

    public List<DirectoryListingFinding> run(String baseUrl, List<String> directoryPaths) {
        if (baseUrl == null || baseUrl.isBlank() || directoryPaths == null || directoryPaths.isEmpty()) {
            return List.of();
        }

        String normalizedBase = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        List<DirectoryListingFinding> findings = new ArrayList<>();

        for (String rawPath : directoryPaths) {
            if (rawPath == null || rawPath.isBlank()) {
                continue;
            }
            String cleanPath = rawPath.trim();
            if (!cleanPath.startsWith("/")) {
                cleanPath = "/" + cleanPath;
            }
            if (!cleanPath.endsWith("/")) {
                cleanPath = cleanPath + "/";
            }

            String targetUrl = normalizedBase + cleanPath;
            HttpResult res = network.get(targetUrl);
            if (!res.ok || res.statusCode != 200 || res.body == null || res.body.isBlank()) {
                continue;
            }

            String lowerBody = res.body.toLowerCase(Locale.ROOT);
            for (String marker : INDEX_MARKERS) {
                if (lowerBody.contains(marker)) {
                    findings.add(new DirectoryListingFinding(
                            targetUrl,
                            DirectoryListingFinding.Severity.MEDIUM,
                            res.statusCode,
                            marker,
                            "Directory listing is enabled; unintended files or backups may be exposed."
                    ));
                    break;
                }
            }
        }

        return Collections.unmodifiableList(findings);
    }
}
