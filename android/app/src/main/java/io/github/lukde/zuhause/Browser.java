package io.github.lukde.zuhause;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import java.util.ArrayList;
import java.util.List;

/** Welcher Browser zeigt Zuhause an? Jeder Browser hat seinen eigenen Speicher, deshalb bleibt die Wahl fest, bis man sie ändert. */
final class Browser {
    static final String CHROME = "com.android.chrome";
    final String paket, name;
    final boolean vollbild, standard;

    private Browser(String p, String n, boolean v, boolean s) { paket = p; name = n; vollbild = v; standard = s; }

    private static SharedPreferences prefs(Context c) { return c.getSharedPreferences("browser", Context.MODE_PRIVATE); }

    /** Echte Browser öffnen jede Adresse, nicht nur eigene Links. */
    private static Intent probe() { return new Intent(Intent.ACTION_VIEW, Uri.parse("https://www.example.com/")).addCategory(Intent.CATEGORY_BROWSABLE); }

    static List<Browser> alle(Context c) {
        PackageManager m = c.getPackageManager();
        ResolveInfo d = m.resolveActivity(probe(), PackageManager.MATCH_DEFAULT_ONLY);
        String std = d == null || d.activityInfo == null ? "" : d.activityInfo.packageName;
        List<Browser> l = new ArrayList<>();
        List<String> da = new ArrayList<>();
        for (ResolveInfo r : m.queryIntentActivities(probe(), PackageManager.MATCH_ALL)) {
            String p = r.activityInfo.packageName;
            if (da.contains(p) || p.equals(c.getPackageName()) || !r.activityInfo.exported) continue;
            da.add(p);
            Browser b = new Browser(p, String.valueOf(r.activityInfo.applicationInfo.loadLabel(m)), vollbild(m, p), p.equals(std));
            l.add(b.standard ? 0 : l.size(), b);
        }
        return l;
    }

    private static boolean vollbild(PackageManager m, String p) {
        Intent i = new Intent("android.support.customtabs.action.CustomTabsService").addCategory("androidx.browser.trusted.category.TrustedWebActivities").setPackage(p);
        return !m.queryIntentServices(i, 0).isEmpty();
    }

    static void waehle(Context c, String p) { prefs(c).edit().putString("p", p).apply(); }

    /** null = noch nicht gewählt oder nicht mehr installiert, dann fragen. */
    static Browser gewaehlt(Context c) {
        List<Browser> l = alle(c);
        String p = prefs(c).getString("p", "");
        for (Browser b : l) if (b.paket.equals(p)) return b;
        if (l.size() == 1) return l.get(0);
        // Fassung 2 lief immer in Chrome. Wer sie hatte, bleibt dort verbunden
        if (p.isEmpty() && update(c)) for (Browser b : l) if (b.paket.equals(CHROME)) { waehle(c, CHROME); return b; }
        return null;
    }

    private static boolean update(Context c) {
        try { PackageInfo i = c.getPackageManager().getPackageInfo(c.getPackageName(), 0); return i.firstInstallTime != i.lastUpdateTime; }
        catch (PackageManager.NameNotFoundException e) { return false; }
    }
}
