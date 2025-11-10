package net.javaguids.hbea.cipher;

import net.javaguids.hbea.cipher.tables.DESTables;
import net.javaguids.hbea.keys.KeyMaterial;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class HybridBlockCipher extends AbstractBlockCipher {
    /*
     * Encryption/decryption pipeline per 64-bit segment:
     * 1) Initial Permutation (IP) scrambles incoming bits for diffusion.
     * 2) Feistel rounds:
     *      - Expansion table (E-box) turns 32-bit half into 48 bits.
     *      - Round subkey XOR injects key material.
     *      - Eight S-Boxes introduce non-linearity (6 bits -> 4 bits each).
     *      - Permutation (P-box) reorders the round output before mixing with the other half.
     * 3) Final Permutation (FP) inverts IP after the last round.
     * 4) Repeat for each 8-byte slice inside the outer 32-byte block.
     */
    private static final int SEGMENT_BITS = 64;
    private static final int SEGMENT_BYTES = SEGMENT_BITS / 8;
    private static final int HALF_BITS = SEGMENT_BITS / 2;

    public HybridBlockCipher(int blockSizeBytes, int rounds) {
        super(blockSizeBytes, rounds);
    }

    @Override
    public byte[] encrypt(byte[] data, KeyMaterial keyMaterial) {
        return super.encrypt(data, keyMaterial);
    }

    @Override
    public byte[] decrypt(byte[] data, KeyMaterial keyMaterial) {
        return super.decrypt(data, keyMaterial);
    }

    public byte[] encrypt(String message, KeyMaterial keyMaterial) {
        // Overloaded encrypt entrypoint that accepts plain strings directly.
        return encrypt(message.getBytes(StandardCharsets.UTF_8), keyMaterial);
    }

    public byte[] decrypt(String message, KeyMaterial keyMaterial) {
        // Overloaded decrypt entrypoint that accepts cipher text as raw UTF-8 bytes.
        return decrypt(message.getBytes(StandardCharsets.UTF_8), keyMaterial);
    }

    @Override
    protected byte[] transformBlock(byte[] block, byte[][] roundKeys, boolean encrypt) {
        if (block.length % SEGMENT_BYTES != 0) {
            throw new IllegalArgumentException("Block must be divisible by 64-bit segments.");
        }
        byte[] result = block.clone();
        for (int offset = 0; offset < block.length; offset += SEGMENT_BYTES) {
            byte[] segment = Arrays.copyOfRange(block, offset, offset + SEGMENT_BYTES);
            byte[] processed = processSegment(segment, roundKeys, encrypt);
            System.arraycopy(processed, 0, result, offset, SEGMENT_BYTES);
        }
        return result;
    }

    private byte[] processSegment(byte[] segment, byte[][] roundKeys, boolean encrypt) {
        int[] ipApplied = permute(bytesToBits(segment), DESTables.INITIAL_PERMUTATION);
        int[] left = Arrays.copyOfRange(ipApplied, 0, HALF_BITS);
        int[] right = Arrays.copyOfRange(ipApplied, HALF_BITS, SEGMENT_BITS);

        for (int round = 0; round < rounds(); round++) {
            int actualRound = encrypt ? round : (rounds() - 1 - round);
            int[] expanded = permute(right, DESTables.EXPANSION);
            int[] roundKeyBits = bytesToBits(roundKeys[actualRound % roundKeys.length]);
            int[] xored = xorBits(expanded, roundKeyBits);
            int[] substituted = substituteWithSBoxes(xored);
            int[] permuted = permute(substituted, DESTables.PERMUTATION);
            int[] newRight = xorBits(left, permuted);
            left = right;
            right = newRight;
        }

        int[] preOutput = concat(right, left);
        int[] finalBits = permute(preOutput, DESTables.FINAL_PERMUTATION);
        return bitsToBytes(finalBits);
    }

    private int[] xorBits(int[] left, int[] right) {
        int[] result = new int[left.length];
        for (int i = 0; i < left.length; i++) {
            result[i] = left[i] ^ right[i];
        }
        return result;
    }

    private int[] substituteWithSBoxes(int[] bits) {
        int[] substituted = new int[HALF_BITS];
        for (int box = 0; box < DESTables.S_BOXES.length; box++) {
            int bitIndex = box * 6;
            int row = (bits[bitIndex] << 1) | bits[bitIndex + 5];
            int col = (bits[bitIndex + 1] << 3)
                    | (bits[bitIndex + 2] << 2)
                    | (bits[bitIndex + 3] << 1)
                    | bits[bitIndex + 4];
            int value = DESTables.S_BOXES[box][row][col];
            for (int bit = 0; bit < 4; bit++) {
                substituted[box * 4 + bit] = (value >> (3 - bit)) & 0x01;
            }
        }
        return substituted;
    }

    private int[] concat(int[] left, int[] right) {
        int[] combined = new int[left.length + right.length];
        System.arraycopy(left, 0, combined, 0, left.length);
        System.arraycopy(right, 0, combined, left.length, right.length);
        return combined;
    }

    private int[] permute(int[] source, int[] table) {
        int[] result = new int[table.length];
        for (int i = 0; i < table.length; i++) {
            result[i] = source[table[i] - 1];
        }
        return result;
    }

    private int[] bytesToBits(byte[] data) {
        int bitCount = data.length * 8;
        int[] bits = new int[bitCount];
        for (int i = 0; i < bitCount; i++) {
            int byteIndex = i / 8;
            int bitIndex = 7 - (i % 8);
            bits[i] = (data[byteIndex] >> bitIndex) & 0x01;
        }
        return bits;
    }

    private byte[] bitsToBytes(int[] bits) {
        byte[] result = new byte[bits.length / 8];
        for (int i = 0; i < bits.length; i++) {
            int byteIndex = i / 8;
            int bitIndex = 7 - (i % 8);
            result[byteIndex] |= bits[i] << bitIndex;
        }
        return result;
    }
}
