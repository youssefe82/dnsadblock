package org.jak_linux.dns66;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

/**
 * Android Private DNS mode. Strict (a provider hostname) sends DNS around this
 * VPN. Automatic is opportunistic and falls back to the virtual resolver.
 */
public final class PrivateDns {
    private static final String TAG = "PrivateDns";
    static final String SETTING_MODE = "private_dns_mode";
    static final String SETTING_SPECIFIER = "private_dns_specifier";

    public enum Mode {
        OFF,
        OPPORTUNISTIC,
        STRICT
    }

    private PrivateDns() {
    }

    /**
     * @param privateDnsActive  {@code LinkProperties.isPrivateDnsActive()}, or null if unknown
     * @param serverName        {@code LinkProperties.getPrivateDnsServerName()}
     * @param settingsMode      Settings.Global private_dns_mode, or null if unreadable
     * @param settingsSpecifier Settings.Global private_dns_specifier
     */
    public static Mode resolve(Boolean privateDnsActive, String serverName, String settingsMode, String settingsSpecifier) {
        if (hasText(serverName)) {
            return Mode.STRICT;
        }
        if ("hostname".equalsIgnoreCase(trim(settingsMode)) && hasText(settingsSpecifier)) {
            return Mode.STRICT;
        }
        if (Boolean.TRUE.equals(privateDnsActive)) {
            return Mode.OPPORTUNISTIC;
        }
        if ("opportunistic".equalsIgnoreCase(trim(settingsMode))) {
            return Mode.OPPORTUNISTIC;
        }
        return Mode.OFF;
    }

    public static Mode current(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return Mode.OFF;
        }
        String settingsMode = readSetting(context, SETTING_MODE);
        String specifier = readSetting(context, SETTING_SPECIFIER);
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return resolve(null, null, settingsMode, specifier);
        }
        Mode result = Mode.OFF;
        boolean sawNetwork = false;
        try {
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue;
                }
                LinkProperties link = cm.getLinkProperties(network);
                if (link == null) {
                    continue;
                }
                sawNetwork = true;
                Mode mode = fromLink(link, settingsMode, specifier);
                if (mode == Mode.STRICT) {
                    return Mode.STRICT;
                }
                if (mode == Mode.OPPORTUNISTIC) {
                    result = Mode.OPPORTUNISTIC;
                }
            }
        } catch (RuntimeException e) {
            Log.w(TAG, "Could not read private DNS state", e);
        }
        if (!sawNetwork) {
            return resolve(null, null, settingsMode, specifier);
        }
        return result;
    }

    /** Reads one network's link properties. Null means only the settings values count. */
    static Mode fromLink(LinkProperties link, String settingsMode, String settingsSpecifier) {
        if (link == null) {
            return resolve(null, null, settingsMode, settingsSpecifier);
        }
        return resolve(link.isPrivateDnsActive(), link.getPrivateDnsServerName(), settingsMode, settingsSpecifier);
    }

    private static String readSetting(Context context, String key) {
        try {
            return Settings.Global.getString(context.getContentResolver(), key);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }
}
