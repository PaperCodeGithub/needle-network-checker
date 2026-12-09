package checks.http.version;

public class OutdatedLibraryFinding {
    public enum Severity {
        LOW,
        MEDIUM
    }

    public final String library;
    public final String detectedVersion;
    public final String recommendedMinVersion;
    public final String scriptSrc;
    public final Severity severity;
    public final String detail;

    public OutdatedLibraryFinding(
            String library,
            String detectedVersion,
            String recommendedMinVersion,
            String scriptSrc,
            Severity severity,
            String detail
    ) {
        this.library = library;
        this.detectedVersion = detectedVersion;
        this.recommendedMinVersion = recommendedMinVersion;
        this.scriptSrc = scriptSrc;
        this.severity = severity;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format(
                "[%s] %s v%s (recommended >= %s) via %s: %s",
                severity, library, detectedVersion, recommendedMinVersion, scriptSrc, detail
        );
    }
}
