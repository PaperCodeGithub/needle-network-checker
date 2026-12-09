package checks.http.CORs;

public class CorsFinding {
    public enum Severity {
        LOW,
        MEDIUM,
        HIGH
    }

    public final String testOrigin;
    public final Severity severity;
    public final String allowOrigin;
    public final String allowCredentials;
    public final String detail;

    public CorsFinding(
            String testOrigin,
            Severity severity,
            String allowOrigin,
            String allowCredentials,
            String detail
    ) {
        this.testOrigin = testOrigin;
        this.severity = severity;
        this.allowOrigin = allowOrigin;
        this.allowCredentials = allowCredentials;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format(
                "[%s] Origin=%s | ACAO=%s | ACAC=%s: %s",
                severity, testOrigin, allowOrigin, allowCredentials, detail
        );
    }
}
