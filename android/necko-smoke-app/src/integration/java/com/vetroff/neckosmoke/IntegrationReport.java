package com.vetroff.neckosmoke;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/** Single worker writer, separate-process readers. Only fixed diagnostic labels. */
final class IntegrationReport {
    private static final String NAME = "integration-report-v7";
    private static final String COMPLETE_START =
            "runtime:starting\nruntime:started\nlistener:starting\nlistener:started\n"
            + "descriptor:starting\ndescriptor:started\ntun:starting\ntun:started\n"
            + "start-result:running\nstop-requested\ntun:stopping\ntun:stopped\n"
            + "descriptor:stopping\ndescriptor:stopped\nlistener:stopping\nlistener:stopped\n"
            + "runtime:stopping";

    static void write(Context context, int pid, long began, String report) throws IOException {
        File destination = new File(context.getFilesDir(), NAME);
        File temp = new File(context.getFilesDir(), NAME + ".tmp");
        try {
            try (FileOutputStream stream = new FileOutputStream(temp);
                    DataOutputStream output = new DataOutputStream(stream)) {
                output.writeInt(pid);
                output.writeLong(began);
                output.writeUTF(report);
                output.flush();
                stream.getFD().sync();
            }
            // Same-directory rename publishes a complete record. The reader
            // never touches the temporary file, even during native exit.
            if (!temp.renameTo(destination)) throw new IOException("Report publication failed");
        } finally {
            temp.delete();
        }
    }

    static String read(Context context) {
        File source = new File(context.getFilesDir(), NAME);
        final int pid;
        final long began;
        final String report;
        try (DataInputStream input = new DataInputStream(new FileInputStream(source))) {
            pid = input.readInt();
            began = input.readLong();
            report = input.readUTF();
            if (pid <= 0 || began <= 0 || report.length() > 4096) return "Invalid diagnostic record";
        } catch (IOException failure) {
            return "No saved integration test";
        }
        if (Build.VERSION.SDK_INT < 30) return report + "\nProcess exit history unavailable";
        try {
            ActivityManager manager = context.getSystemService(ActivityManager.class);
            if (manager != null) {
                for (ApplicationExitInfo info : manager.getHistoricalProcessExitReasons(
                        context.getPackageName(), pid, 8)) {
                    if (info.getPid() != pid || info.getTimestamp() < began
                            || !(context.getPackageName() + ":vetroff_necko").equals(info.getProcessName())) continue;
                    String summary = report + "\nWorker exit: reason=" + info.getReason()
                            + " status=" + info.getStatus();
                    boolean normalExit = info.getReason() == ApplicationExitInfo.REASON_EXIT_SELF
                            && info.getStatus() == 0;
                    if (VpnReportSummary.cleanLocalVpnExit(report, normalExit)) {
                        summary += "\nResult: system-vpn-local-lifecycle-clean-exit-ok"
                                + "\nSystem traffic: " + VpnReportSummary.trafficEvidence(report)
                                + "\nRuntime shutdown delegate: not observed";
                    } else if (normalExit && !report.contains("\nprobe-mode:system-vpn\n") && report.replaceAll("(?m)^(listener-detail|remote-probe):[a-z0-9-]+\\n", "").endsWith(COMPLETE_START)) {
                        boolean remoteRequested = report.contains("\nprobe-mode:remote-https\n");
                        boolean remotePassed = report.contains("\nremote-probe:tcp-https-ok\n");
                        if (!remoteRequested || remotePassed) {
                            summary += remoteRequested
                                    ? "\nResult: remote-https-and-local-clean-exit-ok"
                                    : "\nResult: local-start-and-clean-exit-ok";
                            summary += "\nRuntime shutdown delegate: not observed";
                        }
                    }
                    return summary;
                }
            }
        } catch (RuntimeException ignored) {
            return report + "\nProcess exit history unavailable";
        }
        return report;
    }
}
