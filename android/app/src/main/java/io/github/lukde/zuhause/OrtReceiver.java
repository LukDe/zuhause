package io.github.lukde.zuhause;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import com.google.android.gms.location.Geofence;
import com.google.android.gms.location.GeofencingEvent;
import java.util.List;

/** Das Handy meldet: an einem Ort angekommen oder losgegangen. */
public class OrtReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context ctx, Intent i) {
        GeofencingEvent e = GeofencingEvent.fromIntent(i);
        List<Geofence> l = e == null || e.hasError() ? null : e.getTriggeringGeofences();
        if (l == null) return;
        Context c = ctx.getApplicationContext();
        SharedPreferences p = Orte.prefs(c);
        long jetzt = System.currentTimeMillis();
        for (Geofence g : l) {
            String code = g.getRequestId(), k = "z:" + code;
            // Am Rand des Umkreises springt der Standort: höchstens alle zehn Minuten
            if (Math.abs(jetzt - p.getLong(k, 0)) < 600000) continue;
            p.edit().putLong(k, jetzt).apply();
            OrtJob.plane(c, code, jetzt);
        }
    }
}
