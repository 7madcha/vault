package vault;

import java.util.Arrays;

public class VaultEntry {
    private final String service;
    private final String username;
    private final char[] secret;
    private boolean destroyed;

    public VaultEntry(String service, String username, char[] secret) {
        if (service == null || username == null || secret == null) {
            throw new IllegalArgumentException("Entry fields must not be null.");
        }

        if (service.indexOf('\0') >= 0 || username.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Service and username must not contain NUL.");
        }

        String cleanService = service.trim();
        String cleanUsername = username.trim();

        validateCharacters(cleanService.toCharArray(), 1, 256, "Service");
        validateCharacters(cleanUsername.toCharArray(), 0, 256, "Username");
        validateCharacters(secret, 1, 4096, "Secret");

        this.service = cleanService;
        this.username = cleanUsername;
        this.secret = Arrays.copyOf(secret, secret.length);
        this.destroyed = false;
    }

    public String getService() {
        checkActive();
        return service;
    }

    public String getUsername() {
        checkActive();
        return username;
    }

    public char[] copySecret() {
        checkActive();
        return Arrays.copyOf(secret, secret.length);
    }

    public void destroy() {
        Arrays.fill(secret, '\0');
        destroyed = true;
    }

    private void checkActive() {
        if (destroyed) {
            throw new IllegalStateException("This entry has been destroyed.");
        }
    }

    private static void validateCharacters(char[] text, int minLength,
                                           int maxLength, String fieldName) {
        int characterCount = 0;

        for (int i = 0; i < text.length; i++) {
            char character = text[i];

            if (character == '\0') {
                throw new IllegalArgumentException(fieldName + " must not contain NUL.");
            }

            // Some Unicode characters, such as emoji, occupy two char values.
            if (Character.isHighSurrogate(character)) {
                if (i + 1 >= text.length || !Character.isLowSurrogate(text[i + 1])) {
                    throw new IllegalArgumentException(fieldName + " contains invalid Unicode.");
                }
                i++;
            } else if (Character.isLowSurrogate(character)) {
                throw new IllegalArgumentException(fieldName + " contains invalid Unicode.");
            }

            characterCount++;
            if (characterCount > maxLength) {
                throw new IllegalArgumentException(fieldName + " is too long.");
            }
        }

        if (characterCount < minLength) {
            throw new IllegalArgumentException(fieldName + " must not be empty.");
        }
    }
}
