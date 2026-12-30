package io.github.lukde.zuhause;

import android.content.Context;
import android.util.Base64;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Schickt beim Ankommen oder Losgehen nur einen Code ins eigene Daten-Repo, nie den Standort. Gleicher Weg wie auf dem iPhone. */
final class Melder {
    static final int OK = 0, KEINE_LISTE = 1, ZUGANG = 2, FEHLER = 3;
    private Melder() {}

    /** IOException = kein Netz, später nochmal versuchen. */
    static int melde(Context c, String code) throws IOException {
        JSONObject d = Orte.lies(c);
        if (d == null || !code.matches("[a-z0-9]{4,16}")) return FEHLER;
        String api = "https://api.github.com/repos/" + d.optString("r"), t = d.optString("t"), b = d.optString("b");
        try {
            StringBuilder out = new StringBuilder();
            int s = ruf(api + "/contents/push/ort?ref=" + b, "GET", t, null, out);
            if (s == 401 || s == 403) return ZUGANG;
            if (s == 404) return KEINE_LISTE;
            if (s >= 500) throw new IOException("Server " + s);
            if (s != 200) return FEHLER;
            JSONArray l = new JSONArray(out.toString());
            boolean da = false;
            for (int i = 0; i < l.length() && !da; i++) { String n = l.getJSONObject(i).optString("name"); da = n.equals(code + ".json") || n.startsWith(code + "-"); }
            if (!da) return KEINE_LISTE;
            long at = System.currentTimeMillis();
            String inhalt = Base64.encodeToString(new JSONObject().put("at", at).toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
            s = ruf(api + "/contents/push/go/" + code + "-" + at + ".json", "PUT", t, new JSONObject().put("message", "Update").put("content", inhalt).put("branch", b).toString(), null);
            if (s == 401 || s == 403) return ZUGANG;
            if (s == 409 || s >= 500) throw new IOException("Server " + s);
            if (s != 200 && s != 201) return FEHLER;
            // Klappt der Anstoß nicht, nimmt der stündliche Lauf die Meldung mit
            try { ruf(api + "/dispatches", "POST", t, "{\"event_type\":\"push\"}", null); } catch (IOException e) { /* egal */ }
            return OK;
        } catch (JSONException e) { return FEHLER; }
    }

    private static int ruf(String url, String art, String token, String body, StringBuilder out) throws IOException {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        try {
            h.setInstanceFollowRedirects(false);
            h.setConnectTimeout(8000); h.setReadTimeout(12000);
            h.setRequestMethod(art);
            h.setRequestProperty("Authorization", "Bearer " + token);
            h.setRequestProperty("Accept", "application/vnd.github+json");
            h.setRequestProperty("X-GitHub-Api-Version", "2022-11-28");
            h.setRequestProperty("User-Agent", "Zuhause-Android");
            if (body != null) {
                h.setDoOutput(true); h.setRequestProperty("Content-Type", "application/json");
                byte[] b = body.getBytes(StandardCharsets.UTF_8);
                h.setFixedLengthStreamingMode(b.length); h.getOutputStream().write(b);
            }
            int s = h.getResponseCode();
            if (out != null && s == 200) try (InputStream i = h.getInputStream()) {
                ByteArrayOutputStream o = new ByteArrayOutputStream(); byte[] p = new byte[8192]; int n;
                while ((n = i.read(p)) > 0) { o.write(p, 0, n); if (o.size() > 4000000) throw new IOException("zu groß"); }
                out.append(new String(o.toByteArray(), StandardCharsets.UTF_8));
            }
            return s;
        } finally { h.disconnect(); }
    }
}
