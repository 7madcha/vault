package vault;

import java.lang.reflect.Field;
import java.util.Arrays;

public class VaultEntryTest {
    private static int checks = 0;

    public static void main(String[] args) throws ReflectiveOperationException {
        testOwnershipAndCleanup();
        testLimitsAndUnicode();
        testInvalidFields();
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
