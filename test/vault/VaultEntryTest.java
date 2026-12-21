package vault;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class VaultEntryTest {
    private static int checks = 0;

    public static void main(String[] args) throws ReflectiveOperationException {
        testOwnershipAndCleanup();
        testLimitsAndUnicode();
        testInvalidFields();
        testDestinationsAndIds();
        testInvalidDestinations();
        System.out.println("VaultEntry: " + checks + " checks passed.");
    }

    private static void testOwnershipAndCleanup() throws ReflectiveOperationException {
        char[] input = {' ', 'd', 'e', 'm', 'o', '|', ' ', '\ud83d', '\ude00', ' '};
        char[] expected = Arrays.copyOf(input, input.length);
        VaultEntry entry = null;
        char[] firstCopy = null;
        char[] secondCopy = null;

        try {
            entry = new VaultEntry("  Example service  ", "  demo-user  ", input);
            check("Example service".equals(entry.getService()), "Service is trimmed.");
            check("demo-user".equals(entry.getUsername()), "Username is trimmed.");

            input[1] = 'X';
            firstCopy = entry.copySecret();
            check(Arrays.equals(expected, firstCopy),
                    "Changing the caller's array must not change the entry; spaces and emoji survive.");

            firstCopy[1] = 'Y';
            secondCopy = entry.copySecret();
            check(Arrays.equals(expected, secondCopy),
                    "Changing a returned copy must not change the entry.");

            // Test-only access lets us check that destroy really erases the owned array.
            Field secretField = VaultEntry.class.getDeclaredField("secret");
            secretField.setAccessible(true);
            char[] ownedSecret = (char[]) secretField.get(entry);

            entry.destroy();
            boolean erased = true;
            for (char character : ownedSecret) {
                if (character != '\0') {
                    erased = false;
                }
            }
            check(erased, "Destroy must overwrite the owned array.");
            entry.destroy();
            check(Arrays.equals(ownedSecret, new char[ownedSecret.length]),
                    "A second destroy must keep the buffer erased.");
            check(Arrays.equals(expected, secondCopy),
                    "A returned copy remains the caller's responsibility to erase.");

            try {
                entry.copySecret();
                throw new AssertionError("A destroyed entry must reject secret reads.");
            } catch (IllegalStateException e) {
                checks++;
            }

            try {
                entry.getService();
                throw new AssertionError("A destroyed entry must reject metadata reads.");
            } catch (IllegalStateException e) {
                checks++;
            }

            try {
                entry.getUsername();
                throw new AssertionError("A destroyed entry must reject metadata reads.");
            } catch (IllegalStateException e) {
                checks++;
            }
        } finally {
            Arrays.fill(input, '\0');
            Arrays.fill(expected, '\0');
            if (firstCopy != null) {
                Arrays.fill(firstCopy, '\0');
            }
            if (secondCopy != null) {
                Arrays.fill(secondCopy, '\0');
            }
            if (entry != null) {
                entry.destroy();
            }
        }
    }

    private static void testLimitsAndUnicode() {
        char[] secret = "x".repeat(4096).toCharArray();
        VaultEntry entry = new VaultEntry("s".repeat(256), "u".repeat(256), secret);
        try {
            check(entry.getService().length() == 256, "Maximum service length is accepted.");
            check(entry.getUsername().length() == 256, "Maximum username length is accepted.");
        } finally {
            entry.destroy();
            Arrays.fill(secret, '\0');
        }

        String emoji = "\ud83d\ude00";
        secret = emoji.repeat(4096).toCharArray();
        entry = new VaultEntry(emoji.repeat(256), "", secret);
        try {
            check(entry.getService().codePointCount(0, entry.getService().length()) == 256,
                    "Limits count Unicode characters, not UTF-16 char values.");
            check(entry.getUsername().isEmpty(), "An empty username is allowed.");
        } finally {
            entry.destroy();
            Arrays.fill(secret, '\0');
        }
    }

    private static void testInvalidFields() {
        expectInvalid(null, "user", new char[]{'x'});
        expectInvalid("service", null, new char[]{'x'});
        expectInvalid("service", "user", null);
        expectInvalid("   ", "user", new char[]{'x'});
        expectInvalid("s".repeat(257), "user", new char[]{'x'});
        expectInvalid("service", "u".repeat(257), new char[]{'x'});
        expectInvalid("service", "user", new char[0]);
        expectInvalid("service", "user", "x".repeat(4097).toCharArray());
        expectInvalid("service", "user", "\ud83d\ude00".repeat(4097).toCharArray());
        expectInvalid("bad\0service", "user", new char[]{'x'});
        expectInvalid("service", "bad\0user", new char[]{'x'});
        expectInvalid("\0service", "user", new char[]{'x'});
        expectInvalid("service", "user\0", new char[]{'x'});
        expectInvalid("service", "user", new char[]{'x', '\0'});
        expectInvalid("bad\ud800service", "user", new char[]{'x'});
        expectInvalid("service", "bad\udc00user", new char[]{'x'});
        expectInvalid("service", "user", new char[]{'x', '\ud800'});
        expectInvalid("service", "user", new char[]{'\udc00', 'x'});
    }

    private static void testDestinationsAndIds() {
        VaultDestination website = new VaultDestination(VaultDestination.Type.WEB,
                "HTTPS://Example.COM:443/", "https://example.com/login%20page");
        VaultDestination application = new VaultDestination(VaultDestination.Type.APP,
                "org.example.application");
        check(website.getType() == VaultDestination.Type.WEB, "Website type is retained.");
        check(website.getIdentity().equals("https://example.com"),
                "Website origin normalizes host case and the default HTTPS port.");
        check(website.getLoginUrl().equals("https://example.com/login%20page"),
                "Login paths preserve URL encoding.");
        check(application.getIdentity().equals("org.example.application")
                && application.getLoginUrl().isEmpty(), "Application identity is retained.");
        check(new VaultDestination(VaultDestination.Type.WEB, "https://example.com:8443")
                .getIdentity().equals("https://example.com:8443"), "Non-default port is retained.");
        check(new VaultDestination(VaultDestination.Type.WEB, "https://sub.example.com")
                .getIdentity().equals("https://sub.example.com"), "Subdomains remain separate identities.");

        char[] secret = {'x'};
        VaultEntry entry = null;
        VaultEntry restored = null;
        VaultEntry unlinked = null;
        try {
            List<VaultDestination> destinations = new ArrayList<>();
            destinations.add(website);
            destinations.add(application);
            entry = new VaultEntry("Example", "user", secret, destinations);
            destinations.clear();
            check(entry.getDestinations().size() == 2, "Input list cannot change entry destinations.");
            List<VaultDestination> returned = entry.getDestinations();
            returned.clear();
            check(entry.getDestinations().size() == 2, "Returned list cannot change entry destinations.");
            UUID id = entry.getId();
            restored = new VaultEntry(id, "Example", "user", secret, entry.getDestinations());
            check(restored.getId().equals(id), "Restoring an entry preserves its ID.");
            unlinked = new VaultEntry("Other", "user", secret);
            check(unlinked.getDestinations().isEmpty(), "Existing constructor permits unlinked entries.");
            check(!unlinked.getId().equals(id), "New entries receive distinct IDs.");

            destinations.add(website);
            destinations.add(new VaultDestination(VaultDestination.Type.WEB, "https://EXAMPLE.com:443/"));
            expectInvalidEntryDestinations(id, destinations);
            destinations.clear();
            destinations.add(null);
            expectInvalidEntryDestinations(id, destinations);
            expectInvalidEntryDestinations(id, null);
            expectInvalidEntryDestinations(null, new ArrayList<>());

            entry.destroy();
            try {
                entry.getDestinations();
                throw new AssertionError("Destroyed entry must reject destination reads.");
            } catch (IllegalStateException e) {
                checks++;
            }
            try {
                entry.getId();
                throw new AssertionError("Destroyed entry must reject ID reads.");
            } catch (IllegalStateException e) {
                checks++;
            }
        } finally {
            Arrays.fill(secret, '\0');
            if (entry != null) {
                entry.destroy();
            }
            if (restored != null) {
                restored.destroy();
            }
            if (unlinked != null) {
                unlinked.destroy();
            }
        }
    }

    private static void testInvalidDestinations() {
        expectInvalidDestination(null, "https://example.com", "");
        expectInvalidDestination(VaultDestination.Type.APP, null, "");
        expectInvalidDestination(VaultDestination.Type.APP, "", "");
        check(new VaultDestination(VaultDestination.Type.APP, "app\nidentifier")
                .getIdentity().equals("app\nidentifier"), "Basic destination validation allows internal controls.");
        check(new VaultDestination(VaultDestination.Type.APP, "bad\ud800")
                .getIdentity().equals("bad\ud800"), "Basic destination validation does not check surrogate pairs.");
        expectInvalidDestination(VaultDestination.Type.APP, "app", "https://example.com");
        expectInvalidDestination(VaultDestination.Type.WEB, "https://example.com", null);
        String[] invalidOrigins = {
            "http://example.com", "https://example.com/login", "https://example.com?token=x",
            "https://example.com#fragment", "https://user:pass@example.com", "https://*.example.com",
            "not a website", "https://example.com\n", "x".repeat(2049)
        };
        for (String origin : invalidOrigins) {
            expectInvalidDestination(VaultDestination.Type.WEB, origin, "");
        }
        String[] uriPortForms = {"https://example.com:0", "https://example.com:65536", "https://example.com:"};
        for (String origin : uriPortForms) {
            check(new VaultDestination(VaultDestination.Type.WEB, origin).getType() == VaultDestination.Type.WEB,
                    "Port parsing is delegated to URI without additional checks.");
        }
        String[] invalidLoginUrls = {
            "https://other.com/login", "https://sub.example.com/login", "http://example.com/login",
            "https://example.com:8443/login", "https://example.com/login?token=x",
            "https://example.com/login#fragment"
        };
        for (String loginUrl : invalidLoginUrls) {
            expectInvalidDestination(VaultDestination.Type.WEB, "https://example.com", loginUrl);
        }
    }

    private static void expectInvalidDestination(VaultDestination.Type type, String identity, String loginUrl) {
        try {
            new VaultDestination(type, identity, loginUrl);
            throw new AssertionError("Invalid destination must be rejected.");
        } catch (IllegalArgumentException e) {
            checks++;
        }
    }

    private static void expectInvalidEntryDestinations(UUID id, List<VaultDestination> destinations) {
        char[] secret = {'x'};
        VaultEntry entry = null;
        try {
            entry = new VaultEntry(id, "Example", "user", secret, destinations);
            throw new AssertionError("Invalid entry destinations must be rejected.");
        } catch (IllegalArgumentException e) {
            checks++;
        } finally {
            Arrays.fill(secret, '\0');
            if (entry != null) {
                entry.destroy();
            }
        }
    }

    private static void expectInvalid(String service, String username, char[] secret) {
        VaultEntry entry = null;
        try {
            entry = new VaultEntry(service, username, secret);
            throw new AssertionError("Invalid fields must be rejected.");
        } catch (IllegalArgumentException e) {
            checks++;
        } finally {
            if (secret != null) {
                Arrays.fill(secret, '\0');
            }
            if (entry != null) {
                entry.destroy();
            }
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        checks++;
    }
}
