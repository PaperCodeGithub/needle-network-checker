package checks.vuln;

public class VulnFinding {
    public enum Severity {
        LOW,
        MEDIUM,
        HIGH
    }

    public final String checkName;
    public final String parameter;
    public final String payload;
    public final String evidence;
    public final Severity severity;
    public final String detail;

    public VulnFinding(
            String checkName,
            String parameter,
            String payload,
            String evidence,
            Severity severity,
            String detail
    ) {
        this.checkName = checkName;
        this.parameter = parameter;
        this.payload = payload;
        this.evidence = evidence;
        this.severity = severity;
        this.detail = detail;
    }

    @Override
    public String toString() {
        return String.format(
                "[%s] [%s] param=%s payload=%s evidence=%s — %s",
                severity, checkName, parameter, payload, evidence, detail
        );
    }
}
