package io.github.lukde.zuhause;

import android.Manifest;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import com.google.android.gms.location.Geofence;
import com.google.android.gms.location.GeofencingClient;
import com.google.android.gms.location.GeofencingRequest;
import com.google.android.gms.location.LocationServices;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Die Orte liegen nur in dieser App auf diesem Handy. Das Handy selbst prüft, ob man ankommt oder losgeht. */
final class Orte {
    static final float UMKREIS = 150f;
    private Orte() {}

    interface Fertig { void da(boolean ok); }

    static SharedPreferences prefs(Context c) { return c.getSharedPreferences("orte", Context.MODE_PRIVATE); }

    @SuppressWarnings("deprecation") static int fassung(Context c) {
        try { return c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionCode; }
        catch (PackageManager.NameNotFoundException e) { return 1; }
    }

    static JSONObject lies(Context c) {
        try {
            String s = prefs(c).getString("d", "");
            if (s.isEmpty()) return null;
            byte[] b = Base64.decode(s, Base64.NO_WRAP);
            Cipher k = Cipher.getInstance("AES/GCM/NoPadding");
            k.init(Cipher.DECRYPT_MODE, schluessel(), new GCMParameterSpec(128, b, 0, 12));
            return new JSONObject(new String(k.doFinal(b, 12, b.length - 12), StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | IOException | JSONException | IllegalArgumentException e) { return null; }
    }

    /** Orte und Zugang liegen verschlüsselt. Der Schlüssel steckt im Schlüsselspeicher des Handys und lässt sich nicht auslesen. */
    static boolean speichere(Context c, JSONObject d) {
        try {
            Cipher k = Cipher.getInstance("AES/GCM/NoPadding");
            k.init(Cipher.ENCRYPT_MODE, schluessel());
            byte[] iv = k.getIV(), x = k.doFinal(d.toString().getBytes(StandardCharsets.UTF_8)), b = new byte[12 + x.length];
            if (iv.length != 12) return false;
            System.arraycopy(iv, 0, b, 0, 12); System.arraycopy(x, 0, b, 12, x.length);
            return prefs(c).edit().clear().putString("d", Base64.encodeToString(b, Base64.NO_WRAP)).commit();
        } catch (GeneralSecurityException | IOException e) { return false; }
    }

    private static synchronized SecretKey schluessel() throws GeneralSecurityException, IOException {
        KeyStore s = KeyStore.getInstance("AndroidKeyStore"); s.load(null);
        SecretKey k = (SecretKey) s.getKey("orte", null);
        if (k != null) return k;
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder("orte", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return g.generateKey();
    }

    /** Prüft streng, was aus dem Browser kommt. null = unbrauchbar. */
    static JSONObject pruefe(String b64) {
        try {
            if (b64 == null || b64.length() > 60000) return null;
            JSONObject d = new JSONObject(new String(Base64.decode(b64, Base64.URL_SAFE | Base64.NO_WRAP), StandardCharsets.UTF_8));
            if (!d.getString("r").matches("[A-Za-z0-9._-]{1,60}/[A-Za-z0-9._-]{1,100}") || d.getString("r").contains("..")) return null;
            if (!d.getString("b").matches("[A-Za-z0-9._/-]{1,60}")) return null;
            if (!d.getString("t").matches("[A-Za-z0-9_]{10,255}")) return null;
            JSONArray l = d.getJSONArray("o");
            if (l.length() > 45) return null;
            for (int i = 0; i < l.length(); i++) {
                JSONObject o = l.getJSONObject(i);
                double la = o.getDouble("la"), lo = o.getDouble("lo");
                if (!(Math.abs(la) <= 90 && Math.abs(lo) <= 180)) return null;
                if (!o.getString("an").matches("[a-z0-9]{4,16}") || !o.getString("weg").matches("[a-z0-9]{4,16}")) return null;
                o.getString("n");
            }
            return d;
        } catch (JSONException | IllegalArgumentException e) { return null; }
    }

    static boolean darfVorne(Context c) { return c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED; }

    static boolean darfImmer(Context c) {
        return darfVorne(c) && (Build.VERSION.SDK_INT < 29 || c.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED);
    }

    private static PendingIntent ziel(Context c) {
        int f = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        return PendingIntent.getBroadcast(c, 1, new Intent(c, OrtReceiver.class), f);
    }

    /** Meldet alle Orte neu beim Handy an. Nach einem Neustart und einmal am Tag nötig, sonst vergisst Android sie. */
    static void anmelden(Context ctx, Fertig f) {
        Context c = ctx.getApplicationContext();
        JSONObject d = lies(c);
        GeofencingClient g = LocationServices.getGeofencingClient(c);
        PendingIntent z = ziel(c);
        List<Geofence> l = new ArrayList<>();
        JSONArray o = d == null ? null : d.optJSONArray("o");
        for (int i = 0; o != null && i < o.length(); i++) {
            JSONObject x = o.optJSONObject(i);
            l.add(zaun(x, x.optString("an"), Geofence.GEOFENCE_TRANSITION_ENTER));
            l.add(zaun(x, x.optString("weg"), Geofence.GEOFENCE_TRANSITION_EXIT));
        }
        if (l.isEmpty() || !darfImmer(c)) { g.removeGeofences(z).addOnCompleteListener(t -> f.da(false)); return; }
        GeofencingRequest r = new GeofencingRequest.Builder().setInitialTrigger(0).addGeofences(l).build();
        g.removeGeofences(z).addOnCompleteListener(t -> {
            try { g.addGeofences(r, z).addOnCompleteListener(u -> f.da(u.isSuccessful())); }
            catch (SecurityException e) { f.da(false); }
        });
        taeglich(c);
    }

    private static Geofence zaun(JSONObject x, String code, int art) {
        return new Geofence.Builder().setRequestId(code).setCircularRegion(x.optDouble("la"), x.optDouble("lo"), UMKREIS)
            .setExpirationDuration(Geofence.NEVER_EXPIRE).setTransitionTypes(art).setNotificationResponsiveness(30000).build();
    }

    private static void taeglich(Context c) {
        JobScheduler s = c.getSystemService(JobScheduler.class);
        if (s.getPendingJob(OrtJob.TAEGLICH) == null)
            s.schedule(new JobInfo.Builder(OrtJob.TAEGLICH, new ComponentName(c, OrtJob.class)).setPeriodic(86400000L).setPersisted(true).build());
    }

    static void loeschen(Context c, Fertig f) {
        prefs(c).edit().clear().apply();
        c.getSystemService(JobScheduler.class).cancelAll();
        anmelden(c, f);
    }
}
