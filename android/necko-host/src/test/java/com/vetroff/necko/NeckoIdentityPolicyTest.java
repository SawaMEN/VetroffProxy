package com.vetroff.necko;

public final class NeckoIdentityPolicyTest {
    private static void reject(String name, String pin) {
        try {
            new NeckoIdentityPolicy(name, pin);
            throw new AssertionError("Invalid identity accepted");
        } catch (IllegalArgumentException expected) {
            // Fixed error only.
        }
    }

    public static void main(String[] args) {
        String pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        NeckoIdentityPolicy valid = new NeckoIdentityPolicy("Identity.Example", pin);
        if (!"identity.example".equals(valid.serverName) || !pin.equals(valid.spkiPin)) {
            throw new AssertionError("Identity changed");
        }
        new NeckoIdentityPolicy("", "");
        reject(null, pin);
        reject("127.0.0.1", pin);
        reject("bad/name", pin);
        reject("bad..example", pin);
        reject("bad.example.", pin);
        reject("example", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=");
        reject("example", "sha256/AAAA");
        reject("example", null);
        System.out.println("Necko identity policy tests passed (10 cases)");
    }
}
