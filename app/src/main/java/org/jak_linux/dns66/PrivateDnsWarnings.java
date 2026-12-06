package org.jak_linux.dns66;

import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.provider.Settings;

import androidx.core.app.NotificationCompat;

/**
 * In-app and notification warning while Android Private DNS is locked to a hostname.
 */
public final class PrivateDnsWarnings {
    public static final int NOTIFICATION_ID = 11;

    private PrivateDnsWarnings() {
    }

    public static void update(Context context) {
        if (context == null) {
            return;
        }
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return;
        }
        if (PrivateDns.current(context) != PrivateDns.Mode.STRICT) {
            manager.cancel(NOTIFICATION_ID);
            return;
        }
        NotificationChannels.onCreate(context);
        Intent settings = privateDnsSettingsIntent();
        PendingIntent pending = PendingIntent.getActivity(context, 0, settings,
                PendingIntents.immutable(PendingIntent.FLAG_UPDATE_CURRENT));
        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, NotificationChannels.PRIVATE_DNS)
                .setSmallIcon(R.drawable.ic_warning)
                .setContentTitle(context.getString(R.string.private_dns_warning_title))
                .setContentText(context.getString(R.string.private_dns_warning))
                .setStyle(new NotificationCompat.BigTextStyle().bigText(context.getString(R.string.private_dns_warning)))
                .setContentIntent(pending)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH);
        manager.notify(NOTIFICATION_ID, builder.build());
    }

    public static void openSettings(Context context) {
        if (context == null) {
            return;
        }
        try {
            context.startActivity(privateDnsSettingsIntent());
        } catch (ActivityNotFoundException e) {
            try {
                Intent fallback = new Intent(Settings.ACTION_WIRELESS_SETTINGS);
                fallback.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(fallback);
            } catch (ActivityNotFoundException ignored) {
            }
        }
    }

    private static Intent privateDnsSettingsIntent() {
        Intent intent = new Intent("android.settings.PRIVATE_DNS_SETTINGS");
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return intent;
    }
}
