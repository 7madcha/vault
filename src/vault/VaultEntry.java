package vault;

import java.nio.CharBuffer;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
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
        if (id == null || service == null || username == null || secret == null || destinations == null) {
            throw new IllegalArgumentException("Entry fields must not be null.");
        }

        String cleanService = service.strip();
        String cleanUsername = username.strip();

        if (cleanService.isEmpty() || cleanService.codePointCount(0, cleanService.length()) > 256) {
            throw new IllegalArgumentException("Service must be between 1 and 256 characters.");
        }
        if (cleanUsername.codePointCount(0, cleanUsername.length()) > 256) {
            throw new IllegalArgumentException("Username is too long.");
        }
        if (secret.length == 0 || Character.codePointCount(secret, 0, secret.length) > 4096) {
            throw new IllegalArgumentException("Secret must be between 1 and 4096 characters.");
        }

        if (cleanService.indexOf('\0') >= 0 || cleanUsername.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Entry fields must not contain NUL.");
        }
        for (char character : secret) {
            if (character == '\0') {
                throw new IllegalArgumentException("Secret must not contain NUL.");
            }
        }
        CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder();
        if (!encoder.canEncode(cleanService) || !encoder.canEncode(cleanUsername)
                || !encoder.canEncode(CharBuffer.wrap(secret))) {
            throw new IllegalArgumentException("Entry contains invalid Unicode.");
        }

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
}
