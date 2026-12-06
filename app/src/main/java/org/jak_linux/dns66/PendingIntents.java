package org.jak_linux.dns66;

import android.app.PendingIntent;
import android.os.Build;

/** PendingIntent flags that stay valid from API 21 through current releases. */
public final class PendingIntents {
    private PendingIntents() {
    }

    public static int immutable(int flags) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            return flags | PendingIntent.FLAG_IMMUTABLE;
        }
        return flags;
    }
}
