package org.jak_linux.dns66;

import java.util.Locale;

/**
 * Well-known DNS-over-HTTPS and DNS-over-TLS names. Blocking them makes browsers
 * that are in automatic mode fall back to the filtered system resolver.
 * <p>
 * Resolver addresses are not pulled into the tunnel. Those IPs are shared with
 * plain DNS and with other services, they change, and this VPN only routes the
 * virtual DNS prefixes. A wrong route would black-hole unrelated traffic.
 */
public final class EncryptedDns {
    private static volatile boolean enabled = true;

    /**
     * A query is blocked when it equals one of these names or is a subdomain of one.
     * Each entry is a dedicated resolver name, not a public website.
     */
    private static final String[] SUFFIXES = {
            "dns.google",
            "dns.google.com",
            "cloudflare-dns.com",
            "one.one.one.one",
            "dns.quad9.net",
            "dns9.quad9.net",
            "dns10.quad9.net",
            "dns11.quad9.net",
            "dns12.quad9.net",
            "doh.opendns.com",
            "doh.familyshield.opendns.com",
            "dns.nextdns.io",
            "adguard-dns.com",
            "use-application-dns.net",
    };

    private EncryptedDns() {
    }

    public static void setEnabled(boolean value) {
        enabled = value;
    }

    public static boolean enabled() {
        return enabled;
    }

    public static boolean shouldBlock(String host) {
        return enabled && isResolverHost(host);
    }

    public static boolean isResolverHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String name = host.toLowerCase(Locale.ENGLISH);
        while (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        while (!name.isEmpty()) {
            for (String suffix : SUFFIXES) {
                if (name.equals(suffix)) {
                    return true;
                }
            }
            int dot = name.indexOf('.');
            if (dot < 0) {
                return false;
            }
            String parent = name.substring(dot + 1);
            if (parent.indexOf('.') < 0) {
                return false;
            }
            name = parent;
        }
        return false;
    }
}
