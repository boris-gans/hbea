package net.javaguids.hbea.message;

public interface MessageProcessor {
    // Declares how plaintext should be prepared and later recovered around cipher operations.
    byte[] prepareForEncryption(String message);

    String recoverPlaintext(byte[] decrypted);

    int blockSize();
}
