package com.vetroff.necko;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

public final class NeckoUdpProbeTest {
    private static final String TOKEN = "0123456789abcdef0123456789abcdef";
    public static void main(String[] args) throws Exception {
        for (String invalid : new String[]{"localhost", "1.2.3.256", "224.1.1.1", "01.2.3.4", "0.0.0.0"}) {
            if (NeckoUdpProbe.validTarget(invalid, 12345)) throw new AssertionError("Invalid address");
        }
        check(0, "udp-echo-ok");
        check(1, "udp-no-response");
        check(2, "udp-remote-rejected-3");
        check(3, "udp-echo-mismatch");
        check(4, "udp-invalid-reply");
        System.out.println("UDP probe tests passed (5 socket cases)");
    }
    private static void check(int scenario, String expected) throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            listener.setSoTimeout(5000);
            FutureTask<Void> task = new FutureTask<>(() -> {
                try (Socket socket = listener.accept()) {
                    socket.setSoTimeout(5000);
                    DataInputStream in = new DataInputStream(socket.getInputStream());
                    OutputStream out = socket.getOutputStream();
                    byte[] greeting = new byte[3];
                    in.readFully(greeting);
                    if (greeting[0] != 5 || greeting[1] != 1 || greeting[2] != 2) throw new AssertionError("Greeting");
                    out.write(new byte[]{5, 2}); out.flush();
                    if (in.readUnsignedByte() != 1 || in.readUnsignedByte() != 7) throw new AssertionError("Auth");
                    byte[] user = new byte[7]; in.readFully(user);
                    if (!"vetroff".equals(new String(user, java.nio.charset.StandardCharsets.US_ASCII))
                            || in.readUnsignedByte() != 32) throw new AssertionError("Auth user");
                    byte[] token = new byte[32]; in.readFully(token);
                    if (!TOKEN.equals(new String(token, java.nio.charset.StandardCharsets.US_ASCII))) throw new AssertionError("Token");
                    out.write(new byte[]{1, 0}); out.flush();
                    if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != 0xf0
                            || in.readUnsignedShort() != 0 || in.readUnsignedShort() != 42) throw new AssertionError("UDP header");
                    byte[] packet = new byte[42]; in.readFully(packet);
                    if (packet[3] != 1 || packet[4] != (byte)192 || packet[5] != 0
                            || packet[6] != 2 || packet[7] != 1
                            || packet[8] != 0x30 || packet[9] != 0x39) throw new AssertionError("Destination");
                    if (scenario == 1) out.write(new byte[]{5, 0, 0, 0});
                    else if (scenario == 2) out.write(new byte[]{5, 3, 0, 0});
                    else if (scenario == 4) out.write(new byte[]{5, 0, 5, 0});
                    else {
                        if (scenario == 3) packet[41] ^= 1;
                        out.write(new byte[]{5, 0, 0, 42});
                        out.write(packet);
                    }
                    out.flush();
                }
                return null;
            });
            Thread server = new Thread(task, "udp-probe-fixture"); server.setDaemon(true); server.start();
            String actual = NeckoUdpProbe.run(listener.getLocalPort(), TOKEN, "192.0.2.1", 12345);
            task.get(8, TimeUnit.SECONDS);
            if (!expected.equals(actual)) throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }
}
