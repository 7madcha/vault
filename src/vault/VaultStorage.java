package vault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

// Converts entries to bytes and back. Each text field is written as
// a 4-byte length followed by its strict UTF-8 bytes.
public class VaultStorage {
    private static final int MAX_ENTRIES = 10000;
    private static final int MAX_DESTINATIONS = 64;
    private static final int MAX_TEXT_BYTES = 1024;
    private static final int MAX_SECRET_BYTES = 16384;
    private static final int MAX_DESTINATION_BYTES = 8192;
    // Reserve 40 bytes for the future VLT3 header and 16 for its authentication tag.
    private static final int MAX_PAYLOAD_BYTES = 16 * 1024 * 1024 - 56;

    // The caller owns the returned plaintext bytes and must clear them after use.
    public byte[] encode(List<VaultEntry> entries) throws IOException {
        if (entries == null || entries.size() > MAX_ENTRIES) {
            throw new IOException("Invalid entry count.");
        }
        checkUnique(entries);

        // Each piece is kept separately so every copy can be erased at the end.
        List<byte[]> parts = new ArrayList<>();
        try {
            parts.add(intBytes(entries.size()));
            long size = 4;
            for (VaultEntry entry : entries) {
                int first = parts.size();
                parts.add(intBytes(16));
                parts.add(ByteBuffer.allocate(16).putLong(entry.getId().getMostSignificantBits())
                        .putLong(entry.getId().getLeastSignificantBits()).array());
                addText(parts, entry.getService(), MAX_TEXT_BYTES);
                addText(parts, entry.getUsername(), MAX_TEXT_BYTES);
                char[] secret = entry.copySecret();
                try {
                    addText(parts, CharBuffer.wrap(secret), MAX_SECRET_BYTES);
                } finally {
                    Arrays.fill(secret, '\0');
                }

                List<VaultDestination> destinations = entry.getDestinations();
                if (destinations.size() > MAX_DESTINATIONS) {
                    throw new IOException("Too many destinations for one entry.");
                }
                parts.add(intBytes(destinations.size()));
                for (VaultDestination destination : destinations) {
                    parts.add(new byte[]{(byte) (destination.getType() == VaultDestination.Type.WEB ? 1 : 2)});
                    addText(parts, destination.getIdentity(), MAX_DESTINATION_BYTES);
                    addText(parts, destination.getLoginUrl(), MAX_DESTINATION_BYTES);
                }

                for (int i = first; i < parts.size(); i++) {
                    size += parts.get(i).length;
                }
                if (size > MAX_PAYLOAD_BYTES) {
                    throw new IOException("Vault payload is too large.");
                }
            }

            ByteBuffer output = ByteBuffer.allocate((int) size);
            for (byte[] part : parts) {
                output.put(part);
            }
            return output.array();
        } finally {
            for (byte[] part : parts) {
                Arrays.fill(part, (byte) 0);
            }
        }
    }

    // Future file loading must authenticate/decrypt before calling this method.
    // The caller owns returned entries; input bytes remain the caller's responsibility.
    public List<VaultEntry> decode(byte[] payload) throws IOException {
        if (payload == null || payload.length < 4 || payload.length > MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid payload size.");
        }

        ByteBuffer input = ByteBuffer.wrap(payload);
        List<VaultEntry> entries = new ArrayList<>();
        boolean success = false;
        try {
            int count = readCount(input, MAX_ENTRIES);
            for (int i = 0; i < count; i++) {
                entries.add(readEntry(input));
            }
            if (input.hasRemaining()) {
                throw new IOException("Unexpected trailing data.");
            }
            checkUnique(entries);
            success = true;
            return entries;
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid entry or destination data.");
        } finally {
            if (!success) {
                for (VaultEntry entry : entries) {
                    entry.destroy();
                }
                entries.clear();
            }
        }
    }

    private VaultEntry readEntry(ByteBuffer input) throws IOException {
        if (readCount(input, 16) != 16 || input.remaining() < 16) {
            throw new IOException("Invalid entry ID.");
        }
        UUID id = new UUID(input.getLong(), input.getLong());
        String service = readText(input, MAX_TEXT_BYTES);
        String username = readText(input, MAX_TEXT_BYTES);
        if (!service.equals(service.strip()) || !username.equals(username.strip())) {
            throw new IOException("Stored metadata must already be trimmed.");
        }

        char[] secret = readCharacters(input, MAX_SECRET_BYTES);
        try {
            int count = readCount(input, MAX_DESTINATIONS);
            List<VaultDestination> destinations = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                destinations.add(readDestination(input));
            }
            return new VaultEntry(id, service, username, secret, destinations);
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    private VaultDestination readDestination(ByteBuffer input) throws IOException {
        if (!input.hasRemaining()) {
            throw new IOException("Incomplete destination.");
        }
        VaultDestination.Type type = switch (Byte.toUnsignedInt(input.get())) {
            case 1 -> VaultDestination.Type.WEB;
            case 2 -> VaultDestination.Type.APP;
            default -> throw new IOException("Unknown destination type.");
        };
        String identity = readText(input, MAX_DESTINATION_BYTES);
        String loginUrl = readText(input, MAX_DESTINATION_BYTES);
        VaultDestination destination = new VaultDestination(type, identity, loginUrl);
        // The stored form must be exactly the normalized form.
        if (!identity.equals(destination.getIdentity()) || !loginUrl.equals(destination.getLoginUrl())) {
            throw new IOException("Noncanonical destination.");
        }
        return destination;
    }

    private static void checkUnique(List<VaultEntry> entries) throws IOException {
        Set<UUID> ids = new HashSet<>();
        Set<String> accounts = new HashSet<>();
        for (VaultEntry entry : entries) {
            if (entry == null) {
                throw new IOException("Entry must not be null.");
            }
            String account = entry.getService().toLowerCase(Locale.ROOT) + '\0'
                    + entry.getUsername().toLowerCase(Locale.ROOT);
            if (!ids.add(entry.getId()) || !accounts.add(account)) {
                throw new IOException("Duplicate entry ID or service/username pair.");
            }
        }
    }

    private static byte[] intBytes(int value) {
        return ByteBuffer.allocate(4).putInt(value).array();
    }

    // Adds the 4-byte length, then the UTF-8 bytes. Invalid Unicode is refused, never replaced.
    private static void addText(List<byte[]> parts, CharSequence text, int maxBytes) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(maxBytes);
        try {
            CoderResult result = StandardCharsets.UTF_8.newEncoder()
                    .encode(CharBuffer.wrap(text), buffer, true);
            if (result.isError()) {
                throw new IOException("Invalid Unicode field.");
            }
            if (result.isOverflow()) {
                throw new IOException("Field exceeds its byte limit.");
            }
            parts.add(intBytes(buffer.position()));
            parts.add(Arrays.copyOf(buffer.array(), buffer.position()));
        } finally {
            Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    private static int readCount(ByteBuffer input, int maximum) throws IOException {
        if (input.remaining() < 4) {
            throw new IOException("Incomplete length or count.");
        }
        int value = input.getInt();
        if (value < 0 || value > maximum) {
            throw new IOException("Length or count is out of bounds.");
        }
        return value;
    }

    private static String readText(ByteBuffer input, int maxBytes) throws IOException {
        char[] characters = readCharacters(input, maxBytes);
        try {
            return new String(characters);
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    // Reads a length, then decodes that many bytes as strict UTF-8.
    private static char[] readCharacters(ByteBuffer input, int maxBytes) throws IOException {
        int length = readCount(input, maxBytes);
        if (length > input.remaining()) {
            throw new IOException("Incomplete field.");
        }
        ByteBuffer field = input.slice();
        field.limit(length);
        input.position(input.position() + length);
        CharBuffer decoded = CharBuffer.allocate(length);
        try {
            CoderResult result = StandardCharsets.UTF_8.newDecoder().decode(field, decoded, true);
            if (result.isError()) {
                throw new IOException("Invalid UTF-8 field.");
            }
            return Arrays.copyOf(decoded.array(), decoded.position());
        } finally {
            Arrays.fill(decoded.array(), '\0');
        }
    }
}
