package checks.http.infoleak;

public class InfoDisclosureFinding {
    public enum Severity {
        INFO,
        LOW,
        MEDIUM
    }

    public final String category;
    public final Severity severity;
    public final String evidence;
    public final String detail;

    public InfoDisclosureFinding(String category, Severity severity, String evidence, String detail) {
        this.category = category;
        this.severity = severity;
        this.evidence = evidence;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (%s): %s", severity, category, evidence, detail);
    }
}
