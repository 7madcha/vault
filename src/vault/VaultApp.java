package vault;

import java.util.Arrays;

public class VaultApp {
    public static void main(String[] args) {
        char[] secret = {'d', 'e', 'm', 'o', '-', 'o', 'n', 'l', 'y'};
        VaultEntry entry = null;

        try {
            entry = new VaultEntry("Example service", "demo-user", secret);

            System.out.println("Secret Vault");
            System.out.println("Service: " + entry.getService());
            System.out.println("Username: " + entry.getUsername());
            System.out.println("Entry created.");
        } finally {
            Arrays.fill(secret, '\0');
            if (entry != null) {
                entry.destroy();
            }
        }

        System.out.println("Entry cleared.");
    }
}
