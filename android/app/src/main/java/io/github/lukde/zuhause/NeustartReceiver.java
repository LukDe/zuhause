package io.github.lukde.zuhause;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Nach Neustart oder Update die Orte wieder anmelden. */
public class NeustartReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent i) {
        String a = i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        if (Orte.lies(c) == null) return;
        PendingResult r = goAsync();
        Orte.anmelden(c, ok -> r.finish());
    }
}
