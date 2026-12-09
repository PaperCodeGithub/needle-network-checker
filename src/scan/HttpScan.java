package scan;

import checks.http.CORs.CorsCheck;
import checks.http.CORs.CorsFinding;
import checks.http.enforcement.HttpsEnforcementCheck;
import checks.http.enforcement.HttpsEnforcementFinding;
import checks.http.header.HeaderFinding;
import checks.http.header.SecurityHeadersCheck;
import checks.http.infoleak.InfoDisclosureCheck;
import checks.http.infoleak.InfoDisclosureFinding;
import checks.http.listing.DirectoryListingCheck;
import checks.http.listing.DirectoryListingFinding;
import checks.http.methods.HttpMethodFinding;
import checks.http.methods.UnsafeHttpMethodsCheck;
import checks.http.version.OutdatedFrontendLibsCheck;
import checks.http.version.OutdatedLibraryFinding;
import network.Network;

import java.util.List;

public class HttpScan {

    private static final List<String> DEFAULT_DIRS = List.of(
            "/admin", "/backup", "/backups", "/uploads", "/static", "/assets", "/.git"
    );

    private final String url;
    private final Network network;
    private final List<String> directories;

    public HttpScan(String url, Network network) {
        this(url, network, DEFAULT_DIRS);
    }

    public HttpScan(String url, Network network, List<String> directories) {
        this.url = url;
        this.network = network;
        this.directories = (directories == null || directories.isEmpty()) ? DEFAULT_DIRS : directories;
    }

    public void runAllScan() {
        runHeaderScan();
        runHttpEnforcement();
        runHttpUnsafeMethod();
        runCORScan();
        runInfoScan();
        runDirectoryListing();
        runFrontendOutdatedScan();
    }

    public void runCORScan() {
        CorsCheck check = new CorsCheck(network);
        List<CorsFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No risky CORS headers detected on " + url);
        } else {
            for (CorsFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runHeaderScan() {
        SecurityHeadersCheck check = new SecurityHeadersCheck(network);
        List<HeaderFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No missing core security headers detected on " + url);
        } else {
            for (HeaderFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runInfoScan() {
        InfoDisclosureCheck check = new InfoDisclosureCheck(network);
        List<InfoDisclosureFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No information disclosure indicators found on " + url);
        } else {
            for (InfoDisclosureFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runHttpEnforcement() {
        HttpsEnforcementCheck check = new HttpsEnforcementCheck(network);
        HttpsEnforcementFinding finding = check.run(url);
        System.out.println(finding);
    }

    public void runDirectoryListing() {
        DirectoryListingCheck check = new DirectoryListingCheck(network);
        List<DirectoryListingFinding> findings = check.run(url, directories);
        if (findings.isEmpty()) {
            System.out.println("No directory listings detected on " + url);
        } else {
            for (DirectoryListingFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runHttpUnsafeMethod() {
        UnsafeHttpMethodsCheck check = new UnsafeHttpMethodsCheck(network);
        List<HttpMethodFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No unsafe or unexpected HTTP methods detected on " + url);
        } else {
            for (HttpMethodFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }

    public void runFrontendOutdatedScan() {
        OutdatedFrontendLibsCheck check = new OutdatedFrontendLibsCheck(network);
        List<OutdatedLibraryFinding> findings = check.run(url);
        if (findings.isEmpty()) {
            System.out.println("No outdated frontend library script tags flagged on " + url);
        } else {
            for (OutdatedLibraryFinding finding : findings) {
                System.out.println(finding);
            }
        }
    }
}