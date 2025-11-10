package net.javaguids.hbea.cipher;

import net.javaguids.hbea.keys.KeyMaterial;

import java.util.Arrays;

public abstract class AbstractBlockCipher implements CipherEngine {
    // Provides shared block processing mechanics so concrete ciphers focus on round logic.
    private final int blockSizeBytes;
    private final int rounds;

    protected AbstractBlockCipher(int blockSizeBytes, int rounds) {
        if (blockSizeBytes <= 0 || rounds <= 0) {
            throw new IllegalArgumentException("Block size and rounds must be positive.");
        }
        this.blockSizeBytes = blockSizeBytes;
        this.rounds = rounds;
    }

    @Override
    public byte[] encrypt(byte[] data, KeyMaterial keyMaterial) {
        return processBlocks(data, keyMaterial, true);
    }

    @Override
    public byte[] decrypt(byte[] data, KeyMaterial keyMaterial) {
        return processBlocks(data, keyMaterial, false);
    }

    private byte[] processBlocks(byte[] data, KeyMaterial keyMaterial, boolean encrypt) {
        if (data == null || data.length == 0) {
            return new byte[0];
        }
        if (data.length % blockSizeBytes != 0) {
            throw new IllegalArgumentException("Data length must align with block size.");
        }
        byte[] result = new byte[data.length];
        byte[][] roundKeys = keyMaterial.getRoundKeys();
        for (int offset = 0; offset < data.length; offset += blockSizeBytes) {
            byte[] block = Arrays.copyOfRange(data, offset, offset + blockSizeBytes);
            byte[] transformed = transformBlock(block, roundKeys, encrypt);
            System.arraycopy(transformed, 0, result, offset, blockSizeBytes);
        }
        return result;
    }

    protected int rounds() {
        return rounds;
    }

    protected abstract byte[] transformBlock(byte[] block, byte[][] roundKeys, boolean encrypt);
}
