package vault;

import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class VaultEntry {
    private final UUID id;
    private final String service;
    private final String username;
    private final char[] secret;
    private final List<VaultDestination> destinations;
    private boolean destroyed;

    public VaultEntry(String service, String username, char[] secret) {
        this(service, username, secret, new ArrayList<>());
    }

    public VaultEntry(String service, String username, char[] secret,
                      List<VaultDestination> destinations) {
        this(UUID.randomUUID(), service, username, secret, destinations);
    }

    // Loading from a file must preserve the entry's existing ID.
    public VaultEntry(UUID id, String service, String username, char[] secret,
                      List<VaultDestination> destinations) {
        if (id == null || destinations == null) {
            throw new IllegalArgumentException("Entry ID and destinations must not be null.");
        }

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

        List<VaultDestination> destinationCopies = new ArrayList<>();
        for (VaultDestination destination : destinations) {
            if (destination == null) {
                throw new IllegalArgumentException("A destination must not be null.");
            }
            for (VaultDestination existing : destinationCopies) {
                if (existing.getType() == destination.getType()
                        && existing.getIdentity().equals(destination.getIdentity())) {
                    throw new IllegalArgumentException("Duplicate destination.");
                }
            }
            destinationCopies.add(destination);
        }

        this.id = id;
        this.service = cleanService;
        this.username = cleanUsername;
        this.secret = Arrays.copyOf(secret, secret.length);
        this.destinations = destinationCopies;
        this.destroyed = false;
    }

    public UUID getId() {
        checkActive();
        return id;
    }

    public List<VaultDestination> getDestinations() {
        checkActive();
        return new ArrayList<>(destinations);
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
        destinations.clear();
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
