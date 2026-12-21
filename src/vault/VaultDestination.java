package vault;

import java.net.URI;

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
            throw new IllegalArgumentException("error ,destination is null .");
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
                    throw new IllegalArgumentException("error the compatibilite entre le site et sa page de login.");
                }
                this.loginUrl = this.identity + loginPage.getRawPath();
            }
        } else {
            if (!loginUrl.isEmpty()) {
                throw new IllegalArgumentException("error .");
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
        if (text == null || (!allowEmpty && text.isBlank()) || text.length() > 2048 || !text.equals(text.strip())) {
            throw new IllegalArgumentException("error ,destination invalid.");
        }
    }

    private static URI parseWebsite(String address) {
        URI website;
        try {
            website = URI.create(address);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("adrees invalid .");
        }
        if (!"https".equalsIgnoreCase(website.getScheme())
            || website.getHost() == null
            || website.getRawUserInfo() != null
            || website.getRawQuery() != null
            || website.getRawFragment() != null) {
            throw new IllegalArgumentException("Website must use HTTPS without user info, query, or fragment.");
        }
        return website;
    }

    private static String websiteOrigin(URI website) {
        String origin = "https://" + website.getHost().toLowerCase();
        int port = website.getPort();
        if (port != -1 && port != 443) {
            origin += ":" + port;
        }
        return origin;
    }
}
