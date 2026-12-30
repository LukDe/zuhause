package io.github.lukde.zuhause;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import org.json.JSONArray;
import org.json.JSONObject;

/** Zeigt, welche Orte übernommen werden sollen, und holt die Erlaubnis. zuhause://orte?d=… und zuhause://test?c=… */
public class OrtActivity extends Activity {
    private JSONObject neu;
    private String test, stand = "";
    private LinearLayout box;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // Der Bildschirm soll nicht von anderen Apps überdeckt und so abgetippt werden können
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
        // Keine Screenshots und keine Vorschau im App-Umschalter
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView s = new ScrollView(this);
        box = new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL);
        int p = dp(22); box.setPadding(p, dp(34), p, p); s.addView(box); setContentView(s);
        nimm(getIntent());
    }

    @Override protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); nimm(i); }
    @Override protected void onResume() { super.onResume(); zeige(); }

    private void nimm(Intent i) {
        neu = null; test = null; stand = "";
        Uri u = i.getData();
        if (u != null && "orte".equals(u.getHost())) { neu = Orte.pruefe(u.getQueryParameter("d")); if (neu == null) stand = "Das hat nicht geklappt. Geh zurück zu Zuhause und tippe nochmal auf „Orte verbinden“."; }
        else if (u != null && "test".equals(u.getHost())) test = u.getQueryParameter("c");
        // Der Zugang soll nicht länger als nötig im Aufruf stehen
        i.setData(null);
        zeige();
    }

    private void zeige() {
        box.removeAllViews();
        JSONObject d = neu != null ? neu : Orte.lies(this);
        text("Erinnern am Ort", 26, true);
        if (!stand.isEmpty()) text(stand, 17, true);
        if (d == null) { text("Noch keine Orte verbunden. In Zuhause: Liste öffnen, „Uhrzeit oder Ort“, dann „Orte verbinden“.", 16, false); knopf("Zu Zuhause", this::zurueck); return; }
        if (neu != null) {
            text("Dieses Handy soll merken, wenn du hier ankommst oder losgehst, auch wenn Zuhause zu ist:", 16, false); liste(d);
            text("Dein Standort bleibt auf dem Handy. Übertragen wird nur ein Code an euer eigenes Repo: " + d.optString("r"), 14, false);
            JSONObject alt = Orte.lies(this);
            if (alt != null && !alt.optString("r").equals(d.optString("r"))) text("Achtung: Bisher gingen die Meldungen an " + alt.optString("r") + ". Mach nur weiter, wenn du das gerade selbst umgestellt hast.", 15, true);
            knopf("Orte übernehmen", () -> { if (!Orte.speichere(this, d)) { stand = "Speichern hat nicht geklappt. Bitte nochmal versuchen."; zeige(); return; } neu = null; stand = ""; weiter(); });
            knopf("Abbrechen", this::zurueck); return;
        }
        liste(d);
        if (!Orte.darfVorne(this)) { text("Schritt 1 von 2: Standort erlauben, und zwar „Genau“ und „Bei Nutzung der App“.", 16, false); knopf("Standort erlauben", this::weiter); }
        else if (!Orte.darfImmer(this)) { text("Schritt 2 von 2: Stell den Standort auf „Immer zulassen“. Sonst merkt das Handy nichts, wenn Zuhause zu ist.", 16, false); knopf("Immer zulassen", this::weiter); }
        else {
            text("✓ Eingerichtet. Mit etwas Verzögerung, meist wenige Minuten, kommt die Meldung am Ort.", 16, true);
            if (test != null) { final String c = test; knopf("Probemeldung schicken", () -> probe(c)); }
            text("Kommt nichts an? Handy-Einstellungen → Apps → Zuhause → Akku → „Nicht eingeschränkt“.", 14, false);
        }
        knopf("Zu Zuhause", this::zurueck);
        knopf("Orte von diesem Handy löschen", () -> Orte.loeschen(this, ok -> runOnUiThread(() -> { stand = "Gelöscht. Dieses Handy meldet keine Orte mehr."; zeige(); })));
    }

    private void weiter() {
        if (!Orte.darfVorne(this)) {
            if (Orte.prefs(this).getBoolean("gefragt", false) && !shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION)) { einstellungen(); return; }
            Orte.prefs(this).edit().putBoolean("gefragt", true).apply();
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION}, 1);
        } else if (!Orte.darfImmer(this)) {
            if (Orte.prefs(this).getBoolean("gefragt2", false) && !shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_BACKGROUND_LOCATION)) { einstellungen(); return; }
            Orte.prefs(this).edit().putBoolean("gefragt2", true).apply();
            requestPermissions(new String[]{Manifest.permission.ACCESS_BACKGROUND_LOCATION}, 2);
        } else an();
        zeige();
    }

    private void einstellungen() { startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", getPackageName(), null))); stand = "Dort: Berechtigungen → Standort → „Immer zulassen“ und „Genauen Standort verwenden“."; }

    @Override protected void onRestart() { super.onRestart(); if (neu == null && Orte.lies(this) != null && Orte.darfImmer(this)) an(); }

    @Override public void onRequestPermissionsResult(int nr, String[] p, int[] r) {
        super.onRequestPermissionsResult(nr, p, r);
        if (Orte.darfImmer(this)) an();
        zeige();
    }

    private void an() { Orte.anmelden(this, ok -> runOnUiThread(() -> { stand = ok ? "" : "Android nimmt die Orte gerade nicht an. Ist der Standort am Handy eingeschaltet?"; zeige(); })); }

    private void probe(String code) {
        stand = "Wird geschickt …"; zeige();
        new Thread(() -> {
            String s;
            try {
                int e = Melder.melde(this, code);
                s = e == Melder.OK ? "Geschickt. Der Push kommt in etwa einer Minute." : e == Melder.KEINE_LISTE ? "Für diesen Ort ist gerade keine Liste offen." : e == Melder.ZUGANG ? "Der Zugang gilt nicht mehr. Bitte in Zuhause neu verbinden." : "Das hat nicht geklappt.";
            } catch (IOException e) { s = "Gerade kein Netz."; }
            final String t = s; runOnUiThread(() -> { stand = t; zeige(); });
        }).start();
    }

    private void zurueck() { startActivity(new Intent(this, StartActivity.class)); finish(); }

    private void liste(JSONObject d) {
        JSONArray o = d.optJSONArray("o"); StringBuilder s = new StringBuilder();
        for (int i = 0; o != null && i < o.length(); i++) { String n = o.optJSONObject(i).optString("n"); s.append("📍 ").append(n.length() > 60 ? n.substring(0, 60) : n).append('\n'); }
        text(s.toString().trim(), 17, true);
    }

    private int dp(int x) { return Math.round(x * getResources().getDisplayMetrics().density); }
    private void text(String s, int gr, boolean fett) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(gr); t.setTextColor(0xff1c2b24); t.setPadding(0, dp(6), 0, dp(6));
        if (fett) t.setTypeface(null, android.graphics.Typeface.BOLD); box.addView(t);
    }
    private void knopf(String s, Runnable r) {
        Button b = new Button(this); b.setText(s); b.setAllCaps(false); b.setTextSize(17); b.setMinHeight(dp(52)); b.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams l = new LinearLayout.LayoutParams(-1, -2); l.topMargin = dp(8); b.setLayoutParams(l); b.setOnClickListener(v -> r.run()); box.addView(b);
    }
}
