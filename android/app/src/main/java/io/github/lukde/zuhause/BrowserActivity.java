package io.github.lukde.zuhause;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;

/** Fragt beim ersten Start, in welchem Browser Zuhause laufen soll. Später über langes Drücken auf das Symbol. */
public class BrowserActivity extends Activity {
    private LinearLayout box;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        ScrollView s = new ScrollView(this);
        box = new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL);
        int p = dp(22); box.setPadding(p, dp(34), p, p); s.addView(box); setContentView(s);
    }

    @Override protected void onResume() {
        super.onResume(); box.removeAllViews();
        List<Browser> l = Browser.alle(this);
        Browser jetzt = Browser.gewaehlt(this);
        text("Womit soll Zuhause laufen?", 26, true);
        if (l.isEmpty()) { text("Auf diesem Handy ist kein Browser aktiv. Installiere oder aktiviere einen, zum Beispiel Firefox oder Chrome.", 16, false); return; }
        text("Hast du Zuhause schon benutzt? Dann nimm denselben Browser. Dort bist du schon verbunden.", 16, false);
        for (Browser x : l) {
            Button k = new Button(this);
            k.setText(x.name + (x.standard ? " (dein Standard)" : "") + (jetzt != null && jetzt.paket.equals(x.paket) ? " ✓" : "") + "\n" + (x.vollbild ? "Vollbild, wie eine eigene App" : "mit Adresszeile oben"));
            k.setAllCaps(false); k.setTextSize(17); k.setMinHeight(dp(64));
            LinearLayout.LayoutParams a = new LinearLayout.LayoutParams(-1, -2); a.topMargin = dp(8); k.setLayoutParams(a);
            k.setOnClickListener(v -> {
                Browser.waehle(this, x.paket);
                startActivity(new Intent(this, StartActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK)); finish();
            });
            box.addView(k);
        }
        text("Jeder Browser hat seinen eigenen Speicher. Wechselst du später, verbindest du dich dort einmal neu. Zum Wechseln: lange auf das Symbol von Zuhause drücken, dann „Browser wählen“.", 14, false);
    }

    private int dp(int x) { return Math.round(x * getResources().getDisplayMetrics().density); }
    private void text(String s, int gr, boolean fett) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(gr); t.setTextColor(0xff1c2b24); t.setPadding(0, dp(6), 0, dp(6));
        if (fett) t.setTypeface(null, Typeface.BOLD); box.addView(t);
    }
}
