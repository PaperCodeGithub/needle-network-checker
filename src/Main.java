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


void main(String[] args) {
    /*
    String target = args.length > 0 ? args[0] : "https://www.instagram.com/explore/";
    Network network = new Network();
    SecurityHeadersCheck check = new SecurityHeadersCheck(network);

    List<HeaderFinding> findings = check.run(target);

    if (findings.isEmpty()) {
        System.out.println("No missing core security headers detected on " + target);
    } else {
        findings.forEach(System.out::println);
    }*/

    /*
    Network network = new Network();
    HttpsEnforcementCheck check = new HttpsEnforcementCheck(network);
    HttpsEnforcementFinding finding = check.run("https://www.instagram.com/direct/t/18080524352182545/");
    System.out.println(finding);

     */

    /*
    String targetUrl = args.length > 0 ? args[0] : "https://papercode-frontend.vercel.app/experiments";

    Network network = new Network();
    UnsafeHttpMethodsCheck check = new UnsafeHttpMethodsCheck(network);

    List<HttpMethodFinding> findings = check.run(targetUrl);
    if (findings.isEmpty()) {
        System.out.println("No unsafe or unexpected HTTP methods detected on " + targetUrl);
    } else {
        for (HttpMethodFinding f : findings) {
            System.out.println(f);
        }
    }*/

    String targetUrl = args.length > 0 ? args[0] : "https://papercode-frontend.vercel.app/experiments";
    /*
    Network network = new Network();
    CorsCheck corsCheck = new CorsCheck(network);

    List<CorsFinding> findings = corsCheck.run(targetUrl);
    if (findings.isEmpty()) {
        System.out.println("No risky CORS headers detected on " + targetUrl);
    } else {
        for (CorsFinding finding : findings) {
            System.out.println(finding);
        }
    }*/

    Network network = new Network();
    OutdatedFrontendLibsCheck check = new OutdatedFrontendLibsCheck(network);

    List<OutdatedLibraryFinding> findings = check.run(targetUrl);
    if (findings.isEmpty()) {
        System.out.println("No outdated frontend library script tags flagged on " + targetUrl);
    } else {
        for (OutdatedLibraryFinding finding : findings) {
            System.out.println(finding);
        }
    }


}
