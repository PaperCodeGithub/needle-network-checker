package checks.http.header;

public class HeaderFinding {
    public enum Severity {
        LOW,
        MEDIUM,
        HIGH
    }

    public final String headerName;
    public final Severity severity;
    public final String status;
    public final String detail;

    public HeaderFinding(String headerName, Severity severity, String status, String detail) {
        this.headerName = headerName;
        this.severity = severity;
        this.status = status;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (%s): %s", severity, headerName, status, detail);
    }
}