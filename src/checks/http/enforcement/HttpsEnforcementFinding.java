package checks.http.enforcement;

public class HttpsEnforcementFinding {

    public enum Status {
        ENFORCED,
        WEAK_REDIRECT,
        NOT_ENFORCED,
        UNREACHABLE
    }

    public final String httpUrl;
    public final Status status;
    public final int statusCode;
    public final String locationHeader;
    public final String detail;

    public HttpsEnforcementFinding(
            String httpUrl,
            Status status,
            int statusCode,
            String locationHeader,
            String detail
    ) {
        this.httpUrl = httpUrl;
        this.status = status;
        this.statusCode = statusCode;
        this.locationHeader = locationHeader;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (status=%d, location=%s): %s",
                status, httpUrl, statusCode, locationHeader, detail);
    }
}
