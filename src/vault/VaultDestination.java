package vault;

import java.net.URI;
import java.util.Locale;

public final class VaultDestination {
    public enum Type {
        WEB, APP
    }

    private final Type type;
    private final String identity;
    private final String loginUrl;

    public VaultDestination(Type type, String identity) {
        this(type, identity, "");
    }

    public VaultDestination(Type type, String identity, String loginUrl) {
        if (type == null) {
            throw new IllegalArgumentException("Destination type must not be null.");
        }
        validateText(identity, false);
        validateText(loginUrl, true);

        if (type == Type.WEB) {
            URI website = parseWebsite(identity);
            String path = website.getRawPath();
            if (!path.isEmpty() && !path.equals("/")) {
                throw new IllegalArgumentException("Website identity must contain only its origin.");
            }
            this.identity = websiteOrigin(website);

            if (loginUrl.isEmpty()) {
                this.loginUrl = "";
            } else {
                URI loginPage = parseWebsite(loginUrl);
                if (!websiteOrigin(loginPage).equals(this.identity)) {
                    throw new IllegalArgumentException("Login page must belong to the same website.");
                }
                this.loginUrl = this.identity + loginPage.getRawPath();
            }
        } else {
            if (!loginUrl.isEmpty()) {
                throw new IllegalArgumentException("Application destinations cannot have a login URL.");
            }
            this.identity = identity;
            this.loginUrl = "";
        }
        this.type = type;
    }

    public Type getType() {
        return type;
    }

    public String getIdentity() {
        return identity;
    }

    public String getLoginUrl() {
        return loginUrl;
    }

    private static void validateText(String text, boolean allowEmpty) {
        if (text == null || (!allowEmpty && text.isBlank())
                || text.length() > 2048 || !text.equals(text.strip())) {
            throw new IllegalArgumentException("Invalid destination text.");
        }
        for (int i = 0; i < text.length(); i++) {
            char character = text.charAt(i);
            if (Character.isISOControl(character)) {
                throw new IllegalArgumentException("Destination must not contain control characters.");
            }
            if (Character.isHighSurrogate(character)) {
                if (i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    throw new IllegalArgumentException("Invalid destination Unicode.");
                }
                i++;
            } else if (Character.isLowSurrogate(character)) {
                throw new IllegalArgumentException("Invalid destination Unicode.");
            }
        }
    }

    private static URI parseWebsite(String address) {
        URI website;
        try {
            website = URI.create(address);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid website address.");
        }
        if (!"https".equalsIgnoreCase(website.getScheme()) || website.getHost() == null
                || website.getRawUserInfo() != null || website.getRawQuery() != null
                || website.getRawFragment() != null || website.getPort() == 0
                || website.getPort() > 65535 || website.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Website must use HTTPS without user information, query or fragment.");
        }
        return website;
    }

    private static String websiteOrigin(URI website) {
        String origin = "https://" + website.getHost().toLowerCase(Locale.ROOT);
        int port = website.getPort();
        if (port != -1 && port != 443) {
            origin += ":" + port;
        }
        return origin;
    }
}
