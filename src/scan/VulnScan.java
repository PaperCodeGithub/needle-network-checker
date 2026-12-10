package scan;

import checks.vuln.OpenRedirectCheck;
import checks.vuln.ReflectedXssCheck;
import checks.vuln.SqlInjectionCheck;
import checks.vuln.VulnFinding;
import network.Network;

import java.util.List;

public class VulnScan {

    private final String url;
    private final Network network;

    public VulnScan(String url, Network network) {
        this.url = url;
        this.network = network;
    }

    public void runAllScan() {
        runOpenRedirectScan();
        runReflectedXssScan();
        runSqlInjectionScan();
    }

    public void runOpenRedirectScan() {
        OpenRedirectCheck check = new OpenRedirectCheck(network);
        List<VulnFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No open redirect indicators detected on " + url);
        } else {
            for (VulnFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runReflectedXssScan() {
        ReflectedXssCheck check = new ReflectedXssCheck(network);
        List<VulnFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No reflected XSS indicators detected on " + url);
        } else {
            for (VulnFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runSqlInjectionScan() {
        SqlInjectionCheck check = new SqlInjectionCheck(network);
        List<VulnFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No SQL injection error or behavior shift indicators detected on " + url);
        } else {
            for (VulnFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }
}