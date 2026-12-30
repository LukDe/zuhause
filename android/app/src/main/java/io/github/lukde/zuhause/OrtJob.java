package io.github.lukde.zuhause;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.PersistableBundle;
import java.io.IOException;

/** Überträgt die Meldung, sobald Netz da ist. Nach einer Stunde ohne Netz lohnt sie nicht mehr. */
public class OrtJob extends JobService {
    static final int TAEGLICH = 1;

    static void plane(Context c, String code, long at) {
        PersistableBundle b = new PersistableBundle();
        b.putString("c", code); b.putLong("at", at);
        JobInfo.Builder j = new JobInfo.Builder(1000 + (code.hashCode() & 0xffffff), new ComponentName(c, OrtJob.class))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setExtras(b).setBackoffCriteria(30000, JobInfo.BACKOFF_POLICY_LINEAR);
        if (Build.VERSION.SDK_INT >= 31) j.setExpedited(true);
        JobScheduler s = c.getSystemService(JobScheduler.class);
        if (s.schedule(j.build()) != JobScheduler.RESULT_SUCCESS && Build.VERSION.SDK_INT >= 31) { j.setExpedited(false); s.schedule(j.build()); }
    }

    @Override public boolean onStartJob(JobParameters p) {
        if (p.getJobId() == TAEGLICH) { Orte.anmelden(this, ok -> jobFinished(p, false)); return true; }
        String code = p.getExtras().getString("c", "");
        long at = p.getExtras().getLong("at", 0);
        new Thread(() -> {
            boolean nochmal = false;
            try { if (Melder.melde(this, code) == Melder.ZUGANG) hinweis(); }
            catch (IOException e) { nochmal = System.currentTimeMillis() - at < 3600000L; }
            jobFinished(p, nochmal);
        }).start();
        return true;
    }

    @Override public boolean onStopJob(JobParameters p) { return p.getJobId() != TAEGLICH; }

    private void hinweis() {
        NotificationManager m = getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel("orte", "Orte", NotificationManager.IMPORTANCE_DEFAULT));
        PendingIntent auf = PendingIntent.getActivity(this, 2, new Intent(this, StartActivity.class), PendingIntent.FLAG_IMMUTABLE);
        m.notify(1, new Notification.Builder(this, "orte").setSmallIcon(R.drawable.ic_meldung).setContentTitle("Orte neu verbinden")
            .setContentText("Der Zugang gilt nicht mehr. Öffne Zuhause und verbinde die Orte neu.").setContentIntent(auf).setAutoCancel(true).build());
    }
}
