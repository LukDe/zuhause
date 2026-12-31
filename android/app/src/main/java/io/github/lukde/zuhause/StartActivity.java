package io.github.lukde.zuhause;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import com.google.androidbrowserhelper.trusted.LauncherActivity;
import com.google.androidbrowserhelper.trusted.TwaLauncher;

/** Öffnet die Web-App in dem Browser, den man gewählt hat. Im Vollbild, wenn er das kann. */
public class StartActivity extends LauncherActivity {
    private Browser wahl;

    @Override protected boolean shouldLaunchImmediately() {
        wahl = Browser.gewaehlt(this);
        return wahl != null && wahl.vollbild;
    }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (isFinishing()) return;
        if (wahl == null) { startActivity(new Intent(this, BrowserActivity.class)); finish(); return; }
        if (wahl.vollbild) return;
        // Zum Beispiel Firefox: als Tab in den Farben der App, mit Adresszeile
        Bundle x = new Bundle();
        x.putBinder("android.support.customtabs.extra.SESSION", null);
        x.putInt("android.support.customtabs.extra.TOOLBAR_COLOR", getColor(R.color.gruen));
        try { startActivity(new Intent(Intent.ACTION_VIEW, getLaunchingUrl()).setPackage(wahl.paket).putExtras(x)); }
        catch (ActivityNotFoundException e) { startActivity(new Intent(this, BrowserActivity.class)); }
        finish();
    }

    @Override protected TwaLauncher createTwaLauncher() { return new TwaLauncher(this, wahl.paket); }

    /** Links aus Benachrichtigungen behalten ihr Ziel, sagen der Web-App aber, dass sie in der App läuft. */
    @Override protected Uri getLaunchingUrl() {
        Uri u = super.getLaunchingUrl();
        // Andere Apps sollen hier keine fremde Seite unter unserem Namen öffnen können
        if (!"https".equals(u.getScheme()) || !"lukde.github.io".equals(u.getAuthority()) || u.getPath() == null || !u.getPath().startsWith("/zuhause/") || u.getPath().contains(".."))
            u = Uri.parse("https://lukde.github.io/zuhause/");
        if (u.getQueryParameter("app") != null) return u;
        return u.buildUpon().appendQueryParameter("app", String.valueOf(Orte.fassung(this))).build();
    }
}
