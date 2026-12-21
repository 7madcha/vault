package vault;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public class VaultApp {
    private final List<VaultEntry> entries;

    public VaultApp() {
        this.entries = new ArrayList<>();
    }

    public void addEntry(VaultEntry entry) {
        if (entry == null) {
            throw new IllegalArgumentException("Entry must not be null.");
        }

        String service = entry.getService().toLowerCase(Locale.ROOT);
        String username = entry.getUsername().toLowerCase(Locale.ROOT);
        for (VaultEntry existing : entries) {
            if (existing.getService().toLowerCase(Locale.ROOT).equals(service)
                    && existing.getUsername().toLowerCase(Locale.ROOT).equals(username)) {
                throw new IllegalArgumentException("This service and username already exist.");
            }
        }

        if (entries.size() >= 10000) {
            throw new IllegalArgumentException("The vault is full.");
        }
        int position = 0;
        while (position < entries.size()) {
            VaultEntry existing = entries.get(position);
            int serviceOrder = entry.getService().compareTo(existing.getService());
            int usernameOrder = entry.getUsername().compareTo(existing.getUsername());
            if (serviceOrder < 0 || (serviceOrder == 0 && usernameOrder < 0)) {
                break;
            }
            position++;
        }
        entries.add(position, entry);
    }

    public List<VaultEntry> getEntries() {
        return new ArrayList<>(entries);
    }

    public List<VaultEntry> searchEntries(String searchTerm) {
        if (searchTerm == null || searchTerm.isBlank()) {
            throw new IllegalArgumentException("Enter a service name to search.");
        }

        String term = searchTerm.trim().toLowerCase(Locale.ROOT);
        List<VaultEntry> results = new ArrayList<>();
        for (VaultEntry entry : entries) {
            String service = entry.getService().toLowerCase(Locale.ROOT);
            if (service.contains(term)) {
                results.add(entry);
            }
        }
        return results;
    }

    public void clearEntries() {
        for (VaultEntry entry : entries) {
            entry.destroy();
        }
        entries.clear();
    }

    public static void main(String[] args) {
        VaultApp app = new VaultApp();
        try {
            app.addDemoEntry("GitHub", "saad", "https://github.com");
            app.addDemoEntry("Gmail", "saad@gmail.com", "https://accounts.google.com");
            app.addDemoEntry("GitHub", "work-saad", "https://github.com");

            System.out.println("Secret Vault");
            System.out.println("All entries:");
            printEntries(app.getEntries());

            String searchTerm = "gmail";
            if (args.length > 0) {
                searchTerm = args[0];
            }
            System.out.println("Search: " + displayText(searchTerm));
            printEntries(app.searchEntries(searchTerm));
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        } finally {
            app.clearEntries();
        }
        System.out.println("Entries cleared.");
    }

    private void addDemoEntry(String service, String username, String website) {
        char[] secret = {'d', 'e', 'm', 'o', '-', 'o', 'n', 'l', 'y'};
        VaultEntry entry = null;
        boolean added = false;
        try {
            List<VaultDestination> destinations = new ArrayList<>();
            destinations.add(new VaultDestination(VaultDestination.Type.WEB, website));
            entry = new VaultEntry(service, username, secret, destinations);
            addEntry(entry);
            added = true;
        } finally {
            Arrays.fill(secret, '\0');
            if (!added && entry != null) {
                entry.destroy();
            }
        }
    }

    private static void printEntries(List<VaultEntry> entries) {
        if (entries.isEmpty()) {
            System.out.println("No entries found.");
            return;
        }
        int number = 1;
        for (VaultEntry entry : entries) {
            System.out.println(number + ". " + displayText(entry.getService())
                    + " | " + displayText(entry.getUsername()));
            number++;
        }
    }

    private static String displayText(String text) {
        StringBuilder safeText = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char character = text.charAt(i);
            if (Character.isISOControl(character) || Character.getType(character) == Character.FORMAT
                    || character == '\u2028' || character == '\u2029') {
                safeText.append('?');
            } else {
                safeText.append(character);
            }
        }
        return safeText.toString();
    }
}
