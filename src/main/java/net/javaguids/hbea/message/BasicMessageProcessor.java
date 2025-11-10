package net.javaguids.hbea.message;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import net.javaguids.hbea.exceptions.InvalidInputLengthException;

public final class BasicMessageProcessor implements MessageProcessor {
    // Message processing responsibilities:
    // - guarantee every plaintext is at least one 32-byte block,
    // - pad with spaces so the cipher can process whole blocks,
    // - strip the padding after decryption to reconstruct the original string.
    private final int blockSize;

    public BasicMessageProcessor(int blockSize) {
        if (blockSize <= 0) {
            throw new IllegalArgumentException("Block size must be positive.");
        }
        this.blockSize = blockSize;
    }

    @Override
    public byte[] prepareForEncryption(String message) {
        byte[] source = message == null
                ? new byte[0]
                : message.getBytes(StandardCharsets.UTF_8);
        byte[] ensuredMinimum = ensureMinimumLength(source);
        return padToBlockMultiple(ensuredMinimum);
    }

    @Override
    public String recoverPlaintext(byte[] decrypted) {
        if (decrypted == null) {
            return "";
        }
        String raw = new String(decrypted, StandardCharsets.UTF_8);
        return raw.stripTrailing();
    }

    @Override
    public int blockSize() {
        return blockSize;
    }

    private byte[] ensureMinimumLength(byte[] source) {
        if (source.length >= blockSize) {
            return source;
        }
        try {
            throw new InvalidInputLengthException("Input shorter than the requried block size.");
        } catch (InvalidInputLengthException e) {
            System.err.println("[Warning] " + e.getMessage() + " -> Applying padding...");
        }
        byte[] result = Arrays.copyOf(source, blockSize);
        Arrays.fill(result, source.length, blockSize, (byte) ' ');
        return result;
    }

    private byte[] padToBlockMultiple(byte[] source) {
        int remainder = source.length % blockSize;
        if (remainder == 0) {
            return source;
        }
        int paddedLength = source.length + (blockSize - remainder);
        byte[] padded = Arrays.copyOf(source, paddedLength);
        Arrays.fill(padded, source.length, paddedLength, (byte) ' ');
        return padded;
    }
}
