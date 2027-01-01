package com.vetroff.vpnsmoke;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.ResultReceiver;
import com.vetroff.androidsdk.Androidsdk;
import com.vetroff.androidtun.Androidtun;
import com.vetroff.androidtun.Session;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicBoolean;

/** Verifies Android routing and the first protected carrier packet on loopback.
 * The loopback peer never authenticates and receives no proxy credentials. */
public final class Probe extends VpnService {
    private static final String[] MODES = {"h2-connect", "h2-post", "xhttp-stream-one",
        "xhttp-stream-up", "xhttp-packet-up", "h3-connect", "h3-post"};
    private static final String DEST = "192.0.2.2";
    // Public test fixture. No server key or user data is embedded.
    private static final String PUBLIC_KEY = "xt_n2umGrmxleGOv3AaYK6jO5ROGkGmbYDlrH-ob5To";
    private volatile boolean revoked;
    private ResultReceiver events;
    private String tcpProfile, quicProfile;

    private void report(String line, int result) {
        // Only fixed test names, verdicts and exception types go to logcat.
        android.util.Log.i("VetroffVpnCheck", line);
        Bundle b = new Bundle();
        b.putString("line", line);
        events.send(result, b);
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (events != null) return START_NOT_STICKY;
        events = intent == null ? null : intent.getParcelableExtra("events");
        if (events == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        tcpProfile = intent.getStringExtra("tcp");
        quicProfile = intent.getStringExtra("quic");
        if (tcpProfile == null) tcpProfile = "auto";
        if (quicProfile == null) quicProfile = "auto";
        Notification.Builder n;
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel("test", "Проверка VPN", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
            n = new Notification.Builder(this, "test");
        } else n = new Notification.Builder(this);
        startForeground(1, n.setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("VetrOFF проверяет сокеты VPN").setOngoing(true).build());
        new Thread(this::runTests, "vetroff-vpn-check").start();
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() {
        revoked = true;
        super.onRevoke();
    }

    private boolean routed() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
        return !revoked && caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private void runTests() {
        int ok = 0;
        try (ParcelFileDescriptor tun = new Builder().setSession("VetrOFF test")
                .setMtu(1500).addAddress("192.0.2.1", 32).addRoute(DEST, 32)
                .addAllowedApplication(getPackageName()).establish()) {
            if (tun == null) throw new IOException();
            for (int i = 0; i < 50 && !revoked && !routed(); i++) Thread.sleep(100);
            if (!routed()) throw new IOException();
            report("TUN      OK", 0);
            for (int i = 0; i < MODES.length && routed(); i++) {
                String mode = MODES[i];
                try {
                    exchange(tun, mode, i);
                    ok++;
                    report(mode + "   OK", 0);
                } catch (Exception e) {
                    report(mode + "   сбой • " + e.getClass().getSimpleName(), 0);
                }
            }
        } catch (Exception | LinkageError e) {
            report("Сбой • " + e.getClass().getSimpleName(), 0);
        } finally {
            stopForeground(true);
            stopSelf();
            report("Успешно " + ok + " из 7.\nПроверка завершена.", 1);
        }
    }

    private void exchange(ParcelFileDescriptor tun, String mode, int index) throws Exception {
        boolean h3 = mode.startsWith("h3-");
        InetAddress local = InetAddress.getByName("127.0.0.1");
        try (DatagramSocket udp = h3 ? new DatagramSocket(0, local) : null;
             ServerSocket tcp = h3 ? null : new ServerSocket(0, 1, local);
             Socket trigger = new Socket()) {
            int port = h3 ? udp.getLocalPort() : tcp.getLocalPort();
            String link = Androidsdk.createRealityLink("https://127.0.0.1:" + port, "test", "loopback",
                    mode, "example.org", PUBLIC_KEY, "0123456789abcdef", "firefox-162");
            Androidsdk.validateLink(link);
            AtomicBoolean protectedFd = new AtomicBoolean();
            Session s = Androidtun.startProtectedWithCongestion(link, tun.getFd(), 1500, "", "", true,
                    h3 ? "auto" : tcpProfile, h3 ? quicProfile : "auto", fd -> {
                boolean result = !revoked && protect(fd);
                protectedFd.set(result);
                return result;
            });
            try {
                String status = s.statusJSON();
                String selected = h3 ? quicProfile : tcpProfile;
                String field = h3 ? "quic_congestion" : "tcp_congestion";
                if (!routed() || !s.running() || !status.contains("\"security\":\"reality\""))
                    throw new IOException();
                if (!"auto".equals(selected) && !status.contains("\"" + field + "\":\"" + selected + "\""))
                    throw new IOException();
                // Only this app's /32 test flow is captured. The peer deliberately
                // closes before the SDK authenticates, so connect can fail.
                Thread client = new Thread(() -> {
                    try {
                        if (routed()) trigger.connect(new InetSocketAddress(DEST, 18080 + index), 3500);
                    } catch (IOException expected) { }
                });
                client.start();
                if (h3) {
                    udp.setSoTimeout(4500);
                    DatagramPacket packet = new DatagramPacket(new byte[2048], 2048);
                    udp.receive(packet);
                    if (packet.getLength() < 1200 || !packet.getAddress().isLoopbackAddress()) throw new IOException();
                } else {
                    tcp.setSoTimeout(4500);
                    try (Socket peer = tcp.accept()) {
                        peer.setSoTimeout(2500);
                        if (!peer.getInetAddress().isLoopbackAddress() || peer.getInputStream().read() != 22)
                            throw new IOException();
                    }
                }
                if (!protectedFd.get()) throw new IOException();
                trigger.close();
                client.join(1000);
            } finally {
                s.stop();
            }
        }
    }
}
