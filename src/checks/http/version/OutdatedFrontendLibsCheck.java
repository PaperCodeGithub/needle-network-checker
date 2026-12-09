package checks.http.version;

import network.Network;
import network.http.HttpResult;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class OutdatedFrontendLibsCheck {
    private static final Pattern SCRIPT_SRC_PATTERN = Pattern.compile(
            "<script\\b[^>]*\\bsrc\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern VERSION_TOKEN = Pattern.compile("(\\d+)\\.(\\d+)(?:\\.(\\d+))?");

    // Example baseline thresholds (major.minor.patch) for demonstration
    private static final Map<String, int[]> MIN_VERSIONS = Map.of(
            "jquery", new int[]{3, 5, 0},
            "bootstrap", new int[]{5, 0, 0},
            "lodash", new int[]{4, 17, 21},
            "moment", new int[]{2, 29, 4}
    );

    private final Network network;

    public OutdatedFrontendLibsCheck(Network network) {
        this.network = network;
    }

    public List<OutdatedLibraryFinding> run(String targetUrl) {
        HttpResult result = network.get(targetUrl);
        if (!result.ok || result.body == null || result.body.isBlank()) {
            return List.of();
        }

        List<OutdatedLibraryFinding> findings = new ArrayList<>();
        Matcher scriptMatcher = SCRIPT_SRC_PATTERN.matcher(result.body);

        while (scriptMatcher.find()) {
            String src = scriptMatcher.group(1).trim();
            String lowerSrc = src.toLowerCase(Locale.ROOT);

            for (Map.Entry<String, int[]> entry : MIN_VERSIONS.entrySet()) {
                String libName = entry.getKey();
                if (!lowerSrc.contains(libName)) {
                    continue;
                }

                Matcher verMatcher = VERSION_TOKEN.matcher(lowerSrc);
                if (verMatcher.find()) {
                    int[] found = parseVersion(verMatcher);
                    int[] minVer = entry.getValue();
                    if (compareSemver(found, minVer) < 0) {
                        String foundStr = formatVersion(found);
                        String minStr = formatVersion(minVer);
                        findings.add(new OutdatedLibraryFinding(
                                libName,
                                foundStr,
                                minStr,
                                src,
                                OutdatedLibraryFinding.Severity.MEDIUM,
                                "Frontend script appears older than baseline version " + minStr + "."
                        ));
                    }
                }
            }
        }

        return Collections.unmodifiableList(findings);
    }

    private int[] parseVersion(Matcher m) {
        int major = Integer.parseInt(m.group(1));
        int minor = Integer.parseInt(m.group(2));
        int patch = (m.group(3) != null) ? Integer.parseInt(m.group(3)) : 0;
        return new int[]{major, minor, patch};
    }

    private int compareSemver(int[] a, int[] b) {
        for (int i = 0; i < 3; i++) {
            if (a[i] != b[i]) {
                return Integer.compare(a[i], b[i]);
            }
        }
        return 0;
    }

    private String formatVersion(int[] v) {
        return v[0] + "." + v[1] + "." + v[2];
    }
}
