package checks.http.infoleak;

import network.Network;
import network.http.HttpResult;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class InfoDisclosureCheck {
    private static final List<String> FINGERPRINT_HEADERS = List.of(
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
            "x-generator"
    );

    private static final Pattern VERSION_PATTERN = Pattern.compile("\\b\\d+\\.\\d+(?:\\.\\d+)?\\b");
    private static final Pattern HTML_COMMENT_PATTERN = Pattern.compile("<!--([\\s\\S]*?)-->");

    private static final List<String> TRACE_SIGNATURES = List.of(
            "traceback (most recent call last):",
            "exception in thread",
            "at java.",
            "at org.springframework.",
            "fatal error:",
            "stack trace:",
            "sqlstate[",
            "syntax error in sql"
    );

    private final Network network;

    public InfoDisclosureCheck(Network network) {
        this.network = network;
    }

    public List<InfoDisclosureFinding> run(String targetUrl) {
        HttpResult result = network.get(targetUrl);
        if (!result.ok) {
            return List.of();
        }

        List<InfoDisclosureFinding> findings = new ArrayList<>();

        if (result.headers != null) {
            for (Map.Entry<String, List<String>> entry : result.headers.entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null || entry.getValue().isEmpty()) {
                    continue;
                }
                String lowerKey = entry.getKey().toLowerCase(Locale.ROOT);
                if (FINGERPRINT_HEADERS.contains(lowerKey)) {
                    String value = String.join(", ", entry.getValue()).trim();
                    boolean hasVersion = VERSION_PATTERN.matcher(value).find();
                    findings.add(new InfoDisclosureFinding(
                            "HEADER_BANNER",
                            hasVersion ? InfoDisclosureFinding.Severity.LOW : InfoDisclosureFinding.Severity.INFO,
                            entry.getKey() + ": " + value,
                            hasVersion
                                    ? "Header exposes exact software version details."
                                    : "Header discloses underlying server or framework technology."
                    ));
                }
            }
        }

        // 2. Inspect response body for stack traces, debug output, and HTML comments
        if (result.body != null && !result.body.isBlank()) {
            String lowerBody = result.body.toLowerCase(Locale.ROOT);
            for (String signature : TRACE_SIGNATURES) {
                if (lowerBody.contains(signature)) {
                    findings.add(new InfoDisclosureFinding(
                            "VERBOSE_ERROR",
                            InfoDisclosureFinding.Severity.MEDIUM,
                            signature,
                            "Response body contains verbose error or stack-trace output."
                    ));
                    break;
                }
            }

            Matcher commentMatcher = HTML_COMMENT_PATTERN.matcher(result.body);
            while (commentMatcher.find()) {
                String comment = commentMatcher.group(1).trim();
                String lowerComment = comment.toLowerCase(Locale.ROOT);
                if (lowerComment.contains("todo")
                        || lowerComment.contains("fixme")
                        || lowerComment.contains("password")
                        || lowerComment.contains("secret")
                        || lowerComment.contains("internal")
                        || lowerComment.contains("debug")) {
                    String snippet = comment.length() > 80 ? comment.substring(0, 80) + "..." : comment;
                    findings.add(new InfoDisclosureFinding(
                            "HTML_COMMENT",
                            InfoDisclosureFinding.Severity.LOW,
                            snippet,
                            "HTML comment contains internal developer or debug keywords."
                    ));
                }
            }
        }

        return Collections.unmodifiableList(findings);
    }
}
