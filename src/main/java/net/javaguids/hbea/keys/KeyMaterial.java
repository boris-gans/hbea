package net.javaguids.hbea.keys;

import java.util.Arrays;

public final class KeyMaterial {
    // Holds the master key alongside lightweight round keys for repeated cipher use.
    private final byte[] masterKey;
    private final byte[][] roundKeys;

    public KeyMaterial(byte[] masterKey, byte[][] roundKeys) {
        if (masterKey == null || roundKeys == null) {
            throw new IllegalArgumentException("Key material cannot be null.");
        }
        this.masterKey = masterKey.clone();
        this.roundKeys = cloneRoundKeys(roundKeys);
    }

    public byte[] getMasterKey() {
        return masterKey.clone();
    }

    public byte[][] getRoundKeys() {
        return cloneRoundKeys(roundKeys);
    }

    private byte[][] cloneRoundKeys(byte[][] source) {
        byte[][] copy = new byte[source.length][];
        for (int i = 0; i < source.length; i++) {
            copy[i] = source[i].clone();
        }
        return copy;
    }
}
