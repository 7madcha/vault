package vault;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public class VaultAppTest {
    private static int checks = 0;

    public static void main(String[] args) {
        testEntriesAndSearch();
        testDemoOutput();
        System.out.println("VaultApp: " + checks + " checks passed.");
    }

    private static void testEntriesAndSearch() {
        VaultApp app = new VaultApp();
        VaultEntry first = null;
        VaultEntry second = null;
        VaultEntry other = null;
        VaultEntry duplicate = null;
        char[] secret = {'x'};
        Locale originalLocale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.ENGLISH);
            check(app.getEntries().isEmpty(), "New vault starts empty.");
            check(app.searchEntries("git").isEmpty(), "Searching an empty vault has no results.");
            first = new VaultEntry("GitHub", "saad", secret);
            second = new VaultEntry("GitHub", "work-saad", secret);
            other = new VaultEntry("Gmail", "git-user", secret);
            app.addEntry(first);
            app.addEntry(other);
            app.addEntry(second);
            check(app.getEntries().size() == 3, "Different accounts on one service are allowed.");
            List<VaultEntry> sorted = app.getEntries();
            check(sorted.get(0) == first && sorted.get(1) == second && sorted.get(2) == other,
                    "Entries are sorted by service, then username, regardless of insertion order.");
            List<VaultEntry> matches = app.searchEntries("  gIT  ");
            check(matches.size() == 2 && matches.get(0) == first && matches.get(1) == second,
                    "Service substring search ignores case and surrounding spaces.");
            check(app.searchEntries("gmail").size() == 1, "Single matches work.");
            check(app.searchEntries("unknown").isEmpty(), "Missing service has no results.");
            check(app.searchEntries("git-user").isEmpty(), "Search matches services, not usernames.");
            matches.clear();
            List<VaultEntry> returned = app.getEntries();
            returned.clear();
            check(app.getEntries().size() == 3, "Changing result lists cannot remove vault entries.");

            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            check(app.searchEntries("GIT").isEmpty(), "Case matching follows Turkish default-locale rules.");
            check(app.searchEntries("git").size() == 2, "Lowercase search still matches under Turkish settings.");
            Locale.setDefault(Locale.ENGLISH);
            duplicate = new VaultEntry(" GITHUB ", " SAAD ", secret);
            try {
                app.addEntry(duplicate);
                throw new AssertionError("Duplicate service/username must be refused.");
            } catch (IllegalArgumentException e) {
                checks++;
            }
            check(app.getEntries().size() == 3 && duplicate.getUsername().equals("SAAD"),
                    "Rejected addition leaves the vault unchanged and the candidate with its caller.");

            String[] invalidTerms = {null, "", "   ", "\t", "\u2003"};
            for (String term : invalidTerms) {
                try {
                    app.searchEntries(term);
                    throw new AssertionError("Empty search must be refused.");
                } catch (IllegalArgumentException e) {
                    checks++;
                }
            }
            try {
                app.addEntry(null);
                throw new AssertionError("Null entry must be refused.");
            } catch (IllegalArgumentException e) {
                checks++;
            }
            app.clearEntries();
            check(app.getEntries().isEmpty(), "Cleanup empties the vault.");
            try {
                first.copySecret();
                throw new AssertionError("Cleanup must destroy accepted entries.");
            } catch (IllegalStateException e) {
                checks++;
            }
            app.clearEntries();
            check(app.getEntries().isEmpty(), "Repeated cleanup is safe.");
        } finally {
            Locale.setDefault(originalLocale);
            Arrays.fill(secret, '\0');
            app.clearEntries();
            if (first != null) {
                first.destroy();
            }
            if (second != null) {
                second.destroy();
            }
            if (other != null) {
                other.destroy();
            }
            if (duplicate != null) {
                duplicate.destroy();
            }
        }
    }

    private static void testDemoOutput() {
        String defaultOutput = runDemo(new String[0]);
        check(defaultOutput.contains("Search: ") && defaultOutput.contains("Entries cleared."),
                "Default demo runs the configured search and cleans up.");
        check(runDemo(new String[]{"git"}).contains("Search: git"),
                "An explicit search argument overrides the demo default.");
        check(!defaultOutput.contains("demo-only"), "The demo does not print its dummy password.");
        check(runDemo(new String[]{"unknown"}).contains("No entries found."),
                "Demo explains zero results.");
        check(runDemo(new String[]{" "}).contains("Enter a service name to search."),
                "Demo explains invalid input.");
        String controlOutput = runDemo(new String[]{"\u001b[31m"});
        check(!controlOutput.contains("\u001b"), "Printed search text cannot inject terminal controls.");
    }

    private static String runDemo(String[] args) {
        PrintStream originalOutput = System.out;
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (PrintStream captured = new PrintStream(buffer, true, StandardCharsets.UTF_8)) {
            System.setOut(captured);
            VaultApp.main(args);
        } finally {
            System.setOut(originalOutput);
        }
        return buffer.toString(StandardCharsets.UTF_8);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        checks++;
    }
}
