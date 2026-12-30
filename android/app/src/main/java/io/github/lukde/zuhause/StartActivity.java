package io.github.lukde.zuhause;

import android.content.pm.PackageManager;
import android.net.Uri;
import com.google.androidbrowserhelper.trusted.LauncherActivity;
import com.google.androidbrowserhelper.trusted.TwaLauncher;

/** Öffnet die Web-App im Vollbild. Chrome zuerst, damit ein schon verbundenes Zuhause gleich wieder da ist. */
public class StartActivity extends LauncherActivity {
    private static final String CHROME = "com.android.chrome";

    @Override protected TwaLauncher createTwaLauncher() {
        try {
            if (getPackageManager().getApplicationInfo(CHROME, 0).enabled) return new TwaLauncher(this, CHROME);
        } catch (PackageManager.NameNotFoundException e) { /* dann der Standard-Browser */ }
        return super.createTwaLauncher();
    }

    /** Links aus Benachrichtigungen behalten ihr Ziel, sagen der Web-App aber, dass sie in der App läuft. */
    @Override protected Uri getLaunchingUrl() {
        Uri u = super.getLaunchingUrl();
        if (u.getQueryParameter("app") != null) return u;
        return u.buildUpon().appendQueryParameter("app", String.valueOf(Orte.fassung(this))).build();
    }
}
