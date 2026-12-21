package vault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

public class VaultStorageTest {
    private static int checks = 0;

    public static void main(String[] args) throws IOException {
        testRoundTrip();
        testWireFormatAndMalformedData();
        testUniquenessAndLimits();
        System.out.println("VaultStorage: " + checks + " checks passed.");
    }

    private static void testRoundTrip() throws IOException {
        VaultStorage storage = new VaultStorage();
        List<VaultEntry> original = new ArrayList<>();
        List<VaultEntry> restored = new ArrayList<>();
        char[] secret = {' ', '|', '\t', '\n', '\u00e9', '\ud83d', '\ude00', ' '};
        byte[] payload = null;
        try {
            List<VaultDestination> destinations = new ArrayList<>();
            destinations.add(new VaultDestination(VaultDestination.Type.WEB,
                    "https://example.com:8443", "https://example.com:8443/login%20page"));
            destinations.add(new VaultDestination(VaultDestination.Type.APP, "org.example.application"));
            original.add(new VaultEntry("Service|\t\u00e9\ud83d\ude00", "user|\nname", secret, destinations));
            original.add(new VaultEntry("Other", "", secret));
            payload = storage.encode(original);
            restored = storage.decode(payload);
            check(restored.size() == 2, "Every entry is restored.");
            for (int i = 0; i < original.size(); i++) {
                VaultEntry before = original.get(i);
                VaultEntry after = restored.get(i);
                check(before != after && before.getId().equals(after.getId()),
                        "Restoring creates independent entries with the original IDs.");
                check(before.getService().equals(after.getService())
                        && before.getUsername().equals(after.getUsername()), "Metadata survives unchanged.");
                char[] restoredSecret = after.copySecret();
                try {
                    check(Arrays.equals(secret, restoredSecret), "Secret characters survive unchanged.");
                } finally {
                    Arrays.fill(restoredSecret, '\0');
                }
            }
            List<VaultDestination> targets = restored.get(0).getDestinations();
            check(targets.size() == 2, "Multiple destinations survive.");
            check(targets.get(0).getType() == VaultDestination.Type.WEB
                    && targets.get(0).getIdentity().equals("https://example.com:8443")
                    && targets.get(0).getLoginUrl().equals("https://example.com:8443/login%20page"),
                    "Web identity, effective port, and login link survive.");
            check(targets.get(1).getType() == VaultDestination.Type.APP
                    && targets.get(1).getIdentity().equals("org.example.application")
                    && targets.get(1).getLoginUrl().isEmpty(), "Application identity survives.");
            check(restored.get(1).getDestinations().isEmpty(), "Unlinked entries are supported.");
            Arrays.fill(payload, (byte) 0);
            check(restored.get(0).getService().equals(original.get(0).getService()),
                    "Clearing payload bytes does not change restored objects.");
            original.get(0).destroy();
            check(restored.get(0).getUsername().equals("user|\nname"),
                    "Destroying an original does not destroy its restored entry.");
        } finally {
            Arrays.fill(secret, '\0');
            clear(original);
            clear(restored);
            if (payload != null) {
                Arrays.fill(payload, (byte) 0);
            }
        }
    }

    private static void testWireFormatAndMalformedData() throws IOException {
        VaultStorage storage = new VaultStorage();
        char[] secret = {'x'};
        List<VaultEntry> entries = new ArrayList<>();
        byte[] payload = null;
        byte[] expected = null;
        try {
            byte[] empty = storage.encode(new ArrayList<>());
            try {
                check(Arrays.equals(empty, new byte[4]) && storage.decode(empty).isEmpty(),
                        "Empty payload is a four-byte zero entry count.");
            } finally {
                Arrays.fill(empty, (byte) 0);
            }
            entries.add(new VaultEntry(new UUID(1, 2), "S", "U", secret, new ArrayList<>()));
            payload = storage.encode(entries);
            ByteBuffer reference = ByteBuffer.allocate(43);
            reference.putInt(1).putInt(16).putLong(1).putLong(2);
            reference.putInt(1).put((byte) 'S');
            reference.putInt(1).put((byte) 'U');
            reference.putInt(1).put((byte) 'x').putInt(0);
            expected = reference.array();
            check(Arrays.equals(payload, expected), "Encoding matches the documented independent wire vector.");
            List<VaultEntry> referenceEntries = storage.decode(expected);
            try {
                check(referenceEntries.get(0).getId().equals(new UUID(1, 2)),
                        "The independent reference vector can be decoded.");
            } finally {
                clear(referenceEntries);
            }
            for (int length = 0; length < payload.length; length++) {
                expectInvalidPayload(Arrays.copyOf(payload, length));
            }
            expectInvalidPayload(null);
            expectInvalidPayload(Arrays.copyOf(payload, payload.length + 1));
            rejectInt(payload, 0, -1);
            rejectInt(payload, 0, 10001);
            rejectInt(payload, 4, 15);
            rejectInt(payload, 4, 17);
            rejectInt(payload, 24, -1);
            rejectInt(payload, 24, 1025);
            rejectInt(payload, 24, Integer.MAX_VALUE);
            rejectInt(payload, 34, 16385);
            rejectInt(payload, 39, 65);
            byte[] invalid = payload.clone();
            invalid[28] = (byte) 0xff;
            expectInvalidPayload(invalid);
            invalid = payload.clone();
            invalid[38] = (byte) 0xff;
            expectInvalidPayload(invalid);
            invalid = payload.clone();
            invalid[38] = 0;
            expectInvalidPayload(invalid);

            clear(entries);
            List<VaultDestination> destinations = new ArrayList<>();
            destinations.add(new VaultDestination(VaultDestination.Type.WEB,
                    "https://example.com", "https://example.com/login"));
            entries.add(new VaultEntry("S", "U", secret, destinations));
            Arrays.fill(payload, (byte) 0);
            payload = storage.encode(entries);
            invalid = payload.clone();
            invalid[43] = 3;
            expectInvalidPayload(invalid);
            rejectInt(payload, 44, 8193);
            invalid = payload.clone();
            invalid[56] = 'E';
            expectInvalidPayload(invalid);
            invalid = payload.clone();
            invalid[79] = 'x';
            expectInvalidPayload(invalid);

            clear(entries);
            entries.add(new VaultEntry(new UUID(1, 2), "A", "U", secret, new ArrayList<>()));
            entries.add(new VaultEntry(new UUID(3, 4), "B", "U", secret, new ArrayList<>()));
            Arrays.fill(payload, (byte) 0);
            payload = storage.encode(entries);
            invalid = payload.clone();
            System.arraycopy(invalid, 8, invalid, 47, 16);
            expectInvalidPayload(invalid);
            invalid = payload.clone();
            invalid[67] = 'A';
            expectInvalidPayload(invalid);
        } finally {
            Arrays.fill(secret, '\0');
            clear(entries);
            if (payload != null) {
                Arrays.fill(payload, (byte) 0);
            }
            if (expected != null) {
                Arrays.fill(expected, (byte) 0);
            }
        }
    }

    private static void testUniquenessAndLimits() throws IOException {
        VaultStorage storage = new VaultStorage();
        List<VaultEntry> entries = new ArrayList<>();
        char[] secret = "\ud83d\ude00".repeat(4096).toCharArray();
        byte[] payload = null;
        try {
            entries.add(new VaultEntry("\ud83d\ude00".repeat(256), "u".repeat(256), secret));
            payload = storage.encode(entries);
            List<VaultEntry> restored = storage.decode(payload);
            try {
                char[] restoredSecret = restored.get(0).copySecret();
                try {
                    check(Arrays.equals(secret, restoredSecret), "Maximum-length Unicode secrets survive.");
                } finally {
                    Arrays.fill(restoredSecret, '\0');
                }
            } finally {
                clear(restored);
            }
            expectInvalidEntries(Collections.nCopies(10001, entries.get(0)));
            entries.add(entries.get(0));
            expectInvalidEntries(entries);
            entries.remove(1);
            entries.add(new VaultEntry(entries.get(0).getService(), entries.get(0).getUsername(), secret));
            expectInvalidEntries(entries);
            entries.add(null);
            expectInvalidEntries(entries);
            expectInvalidEntries(null);
            clear(entries);

            List<VaultDestination> destinations = new ArrayList<>();
            for (int i = 0; i < 64; i++) {
                destinations.add(new VaultDestination(VaultDestination.Type.APP, "org.example.app" + i));
            }
            entries.add(new VaultEntry("S", "U", secret, destinations));
            Arrays.fill(payload, (byte) 0);
            payload = storage.encode(entries);
            restored = storage.decode(payload);
            try {
                check(restored.get(0).getDestinations().size() == 64, "64 destinations are supported.");
            } finally {
                clear(restored);
            }
            clear(entries);
            destinations.add(new VaultDestination(VaultDestination.Type.APP, "org.example.extra"));
            entries.add(new VaultEntry("S", "U", secret, destinations));
            expectInvalidEntries(entries);
            clear(entries);
            for (int i = 0; i < 1100; i++) {
                entries.add(new VaultEntry("Service" + i, "user", secret));
            }
            expectInvalidEntries(entries);
            expectInvalidPayload(new byte[16 * 1024 * 1024 - 55]);
        } finally {
            Arrays.fill(secret, '\0');
            clear(entries);
            if (payload != null) {
                Arrays.fill(payload, (byte) 0);
            }
        }
    }

    private static void rejectInt(byte[] original, int offset, int value) throws IOException {
        byte[] invalid = original.clone();
        ByteBuffer.wrap(invalid).putInt(offset, value);
        expectInvalidPayload(invalid);
    }

    private static void expectInvalidPayload(byte[] payload) throws IOException {
        List<VaultEntry> unexpected = null;
        byte[] before = payload == null ? null : payload.clone();
        try {
            unexpected = new VaultStorage().decode(payload);
            throw new AssertionError("Invalid payload must be refused without publishing entries.");
        } catch (IOException e) {
            check(Arrays.equals(payload, before), "Rejected input bytes remain unchanged.");
        } finally {
            if (unexpected != null) {
                clear(unexpected);
            }
            if (payload != null) {
                Arrays.fill(payload, (byte) 0);
                Arrays.fill(before, (byte) 0);
            }
        }
    }

    private static void expectInvalidEntries(List<VaultEntry> entries) throws IOException {
        byte[] unexpected = null;
        try {
            unexpected = new VaultStorage().encode(entries);
            throw new AssertionError("Invalid or oversized entry list must be refused.");
        } catch (IOException e) {
            checks++;
        } finally {
            if (unexpected != null) {
                Arrays.fill(unexpected, (byte) 0);
            }
        }
    }

    private static void clear(List<VaultEntry> entries) {
        for (VaultEntry entry : entries) {
            if (entry != null) {
                entry.destroy();
            }
        }
        entries.clear();
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        checks++;
    }
}
