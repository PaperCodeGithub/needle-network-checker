package checks.http.methods;

public class HttpMethodFinding {
    public enum Severity {
        LOW,
        MEDIUM,
        HIGH
    }

    public final String method;
    public final Severity severity;
    public final int statusCode;
    public final String detail;

    public HttpMethodFinding(String method, Severity severity, int statusCode, String detail) {
        this.method = method;
        this.severity = severity;
        this.statusCode = statusCode;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (status=%d): %s", severity, method, statusCode, detail);
    }
}
