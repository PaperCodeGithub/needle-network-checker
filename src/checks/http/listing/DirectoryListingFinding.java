package checks.http.listing;

public class DirectoryListingFinding {
    public enum Severity {
        LOW,
        MEDIUM
    }

    public final String directoryUrl;
    public final Severity severity;
    public final int statusCode;
    public final String matchedMarker;
    public final String detail;

    public DirectoryListingFinding(
            String directoryUrl,
            Severity severity,
            int statusCode,
            String matchedMarker,
            String detail
    ) {
        this.directoryUrl = directoryUrl;
        this.severity = severity;
        this.statusCode = statusCode;
        this.matchedMarker = matchedMarker;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (status=%d, marker=%s): %s",
                severity, directoryUrl, statusCode, matchedMarker, detail);
    }
}
