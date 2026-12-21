package vault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

public class VaultStorage {
    private static final int MAX_ENTRIES = 10000;
    private static final int MAX_DESTINATIONS = 64;
    private static final int MAX_METADATA_BYTES = 1024;
    private static final int MAX_SECRET_BYTES = 16384;
    private static final int MAX_DESTINATION_BYTES = 8192;
    // Reserve 40 bytes for the future VLT3 header and 16 for its authentication tag.
    private static final int MAX_PAYLOAD_BYTES = 16 * 1024 * 1024 - 56;

    public VaultStorage() {
    }

    // The caller owns the returned plaintext bytes and must clear them after use.
    public byte[] encode(List<VaultEntry> entries) throws IOException {
        if (entries == null || entries.size() > MAX_ENTRIES) {
            throw new IOException("Invalid entry count.");
        }

        ByteBuffer output = ByteBuffer.allocate(payloadSize(entries));
        boolean success = false;
        try {
            output.putInt(entries.size());
            for (VaultEntry entry : entries) {
                output.putInt(16);
                output.putLong(entry.getId().getMostSignificantBits());
                output.putLong(entry.getId().getLeastSignificantBits());
                writeText(output, entry.getService(), MAX_METADATA_BYTES);
                writeText(output, entry.getUsername(), MAX_METADATA_BYTES);
                char[] secret = entry.copySecret();
                try {
                    writeCharacters(output, CharBuffer.wrap(secret), MAX_SECRET_BYTES);
                } finally {
                    Arrays.fill(secret, '\0');
                }

                List<VaultDestination> destinations = entry.getDestinations();
                output.putInt(destinations.size());
                for (VaultDestination destination : destinations) {
                    output.put((byte) (destination.getType() == VaultDestination.Type.WEB ? 1 : 2));
                    writeText(output, destination.getIdentity(), MAX_DESTINATION_BYTES);
                    writeText(output, destination.getLoginUrl(), MAX_DESTINATION_BYTES);
                }
            }
            if (output.hasRemaining()) {
                throw new IOException("Entry data changed during encoding.");
            }
            success = true;
            return output.array();
        } finally {
            if (!success) {
                Arrays.fill(output.array(), (byte) 0);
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
        Set<UUID> ids = new HashSet<>();
        Set<String> accounts = new HashSet<>();
        boolean success = false;
        try {
            int entryCount = readCount(input, MAX_ENTRIES);
            for (int i = 0; i < entryCount; i++) {
                if (readCount(input, 16) != 16 || input.remaining() < 16) {
                    throw new IOException("Invalid entry ID.");
                }
                UUID id = new UUID(input.getLong(), input.getLong());
                String service = readText(input, MAX_METADATA_BYTES);
                String username = readText(input, MAX_METADATA_BYTES);
                if (!service.equals(service.trim()) || !username.equals(username.trim())) {
                    throw new IOException("Stored metadata must already be trimmed.");
                }

                char[] secret = readCharacters(input, MAX_SECRET_BYTES);
                VaultEntry entry = null;
                try {
                    int destinationCount = readCount(input, MAX_DESTINATIONS);
                    List<VaultDestination> destinations = new ArrayList<>();
                    for (int j = 0; j < destinationCount; j++) {
                        if (!input.hasRemaining()) {
                            throw new IOException("Incomplete destination.");
                        }
                        int typeCode = Byte.toUnsignedInt(input.get());
                        VaultDestination.Type type;
                        if (typeCode == 1) {
                            type = VaultDestination.Type.WEB;
                        } else if (typeCode == 2) {
                            type = VaultDestination.Type.APP;
                        } else {
                            throw new IOException("Unknown destination type.");
                        }
                        String identity = readText(input, MAX_DESTINATION_BYTES);
                        String loginUrl = readText(input, MAX_DESTINATION_BYTES);
                        VaultDestination destination = new VaultDestination(type, identity, loginUrl);
                        if (!identity.equals(destination.getIdentity())
                                || !loginUrl.equals(destination.getLoginUrl())) {
                            throw new IOException("Noncanonical destination.");
                        }
                        destinations.add(destination);
                    }
                    entry = new VaultEntry(id, service, username, secret, destinations);
                    checkUnique(entry, ids, accounts);
                    entries.add(entry);
                    entry = null;
                } finally {
                    Arrays.fill(secret, '\0');
                    if (entry != null) {
                        entry.destroy();
                    }
                }
            }
            if (input.hasRemaining()) {
                throw new IOException("Unexpected trailing data.");
            }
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

    private int payloadSize(List<VaultEntry> entries) throws IOException {
        long size = 4;
        Set<UUID> ids = new HashSet<>();
        Set<String> accounts = new HashSet<>();
        for (VaultEntry entry : entries) {
            if (entry == null) {
                throw new IOException("Entry must not be null.");
            }
            checkUnique(entry, ids, accounts);
            size += 20;
            size += 4 + utf8Length(entry.getService(), MAX_METADATA_BYTES);
            size += 4 + utf8Length(entry.getUsername(), MAX_METADATA_BYTES);
            char[] secret = entry.copySecret();
            try {
                size += 4 + utf8Length(CharBuffer.wrap(secret), MAX_SECRET_BYTES);
            } finally {
                Arrays.fill(secret, '\0');
            }
            List<VaultDestination> destinations = entry.getDestinations();
            if (destinations.size() > MAX_DESTINATIONS) {
                throw new IOException("Too many destinations for one entry.");
            }
            size += 4;
            for (VaultDestination destination : destinations) {
                size += 1;
                size += 4 + utf8Length(destination.getIdentity(), MAX_DESTINATION_BYTES);
                size += 4 + utf8Length(destination.getLoginUrl(), MAX_DESTINATION_BYTES);
            }
            if (size > MAX_PAYLOAD_BYTES) {
                throw new IOException("Vault payload is too large.");
            }
        }
        return (int) size;
    }

    private void checkUnique(VaultEntry entry, Set<UUID> ids, Set<String> accounts) throws IOException {
        String account = entry.getService().toLowerCase(Locale.ROOT) + '\0'
                + entry.getUsername().toLowerCase(Locale.ROOT);
        if (!ids.add(entry.getId()) || !accounts.add(account)) {
            throw new IOException("Duplicate entry ID or service/username pair.");
        }
    }

    private int utf8Length(CharSequence text, int maxBytes) throws IOException {
        int length = 0;
        for (int i = 0; i < text.length(); i++) {
            char character = text.charAt(i);
            if (character <= 0x7f) {
                length++;
            } else if (character <= 0x7ff) {
                length += 2;
            } else if (Character.isHighSurrogate(character)) {
                if (i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    throw new IOException("Invalid Unicode field.");
                }
                length += 4;
                i++;
            } else if (Character.isLowSurrogate(character)) {
                throw new IOException("Invalid Unicode field.");
            } else {
                length += 3;
            }
            if (length > maxBytes) {
                throw new IOException("Field exceeds its byte limit.");
            }
        }
        return length;
    }

    private void writeText(ByteBuffer output, String text, int maxBytes) throws IOException {
        writeCharacters(output, CharBuffer.wrap(text), maxBytes);
    }

    private void writeCharacters(ByteBuffer output, CharBuffer characters, int maxBytes) throws IOException {
        ByteBuffer encoded = ByteBuffer.allocate(utf8Length(characters, maxBytes));
        try {
            CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            CoderResult result = encoder.encode(characters, encoded, true);
            if (result.isError()) {
                result.throwException();
            }
            if (result.isOverflow() || !encoder.flush(encoded).isUnderflow()) {
                throw new IOException("Cannot encode field.");
            }
            encoded.flip();
            if (output.remaining() < 4 + encoded.remaining()) {
                throw new IOException("Encoded field exceeds its size limit.");
            }
            output.putInt(encoded.remaining());
            output.put(encoded);
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid Unicode field.");
        } finally {
            Arrays.fill(encoded.array(), (byte) 0);
        }
    }

    private int readCount(ByteBuffer input, int maximum) throws IOException {
        if (input.remaining() < 4) {
            throw new IOException("Incomplete length or count.");
        }
        int value = input.getInt();
        if (value < 0 || value > maximum) {
            throw new IOException("Length or count is out of bounds.");
        }
        return value;
    }

    private String readText(ByteBuffer input, int maxBytes) throws IOException {
        char[] characters = readCharacters(input, maxBytes);
        try {
            return new String(characters);
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    private char[] readCharacters(ByteBuffer input, int maxBytes) throws IOException {
        int length = readCount(input, maxBytes);
        if (length > input.remaining()) {
            throw new IOException("Incomplete field.");
        }
        ByteBuffer field = input.slice();
        field.limit(length);
        input.position(input.position() + length);
        CharBuffer decoded = CharBuffer.allocate(length);
        try {
            CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            CoderResult result = decoder.decode(field, decoded, true);
            if (result.isError()) {
                result.throwException();
            }
            if (result.isOverflow() || !decoder.flush(decoded).isUnderflow()) {
                throw new IOException("Cannot decode field.");
            }
            decoded.flip();
            char[] characters = new char[decoded.remaining()];
            decoded.get(characters);
            return characters;
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid UTF-8 field.");
        } finally {
            Arrays.fill(decoded.array(), '\0');
        }
    }
}
