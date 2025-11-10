package net.javaguids.hbea.keys;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class SHA256KeyGenerator implements KeyGenerator {
    // Key generation flow:
    // 1) hash the seed with SHA-256 (deterministic 256-bit master key),
    // 2) slice/mix bytes into eight 48-bit round keys so the expansion table has full-width material to XOR.
    private static final int ROUND_KEY_BYTES = 6;
    private static final int TOTAL_ROUND_KEYS = 8;

    @Override
    public KeyMaterial generateFromSeed(String seed) {
        String normalized = (seed == null || seed.isBlank()) ? "default-seed" : seed.trim();
        byte[] masterKey = sha256(normalized.getBytes(StandardCharsets.UTF_8));
        byte[][] roundKeys = deriveRoundKeys(masterKey);
        return new KeyMaterial(masterKey, roundKeys);
    }

    private byte[] sha256(byte[] input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available in this environment.", ex);
        }
    }

    private byte[][] deriveRoundKeys(byte[] masterKey) {
        byte[][] roundKeys = new byte[TOTAL_ROUND_KEYS][ROUND_KEY_BYTES];
        for (int round = 0; round < TOTAL_ROUND_KEYS; round++) {
            for (int i = 0; i < ROUND_KEY_BYTES; i++) {
                int lhsIndex = (round * 4 + i) % masterKey.length;
                int rhsIndex = (lhsIndex + 11) % masterKey.length;
                int mixed = ((masterKey[lhsIndex] & 0xFF) ^ ((masterKey[rhsIndex] & 0xFF) << 1)) & 0xFF;
                roundKeys[round][i] = (byte) mixed;
            }
        }
        return roundKeys;
    }
}
