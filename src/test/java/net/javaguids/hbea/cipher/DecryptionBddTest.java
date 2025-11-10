package net.javaguids.hbea.cipher;

import net.javaguids.hbea.keys.KeyGenerator;
import net.javaguids.hbea.keys.KeyMaterial;
import net.javaguids.hbea.keys.SHA256KeyGenerator;
import net.javaguids.hbea.message.BasicMessageProcessor;
import net.javaguids.hbea.message.MessageProcessor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DecryptionBddTest {
    private static final int BLOCK_SIZE = 32;
    private static final int ROUNDS = 8;
    private final CipherEngine cipher = new HybridBlockCipher(BLOCK_SIZE, ROUNDS);
    private final KeyGenerator keyGenerator = new SHA256KeyGenerator();
    private final MessageProcessor processor = new BasicMessageProcessor(BLOCK_SIZE);

    @Test
    @DisplayName("Given a single-block plaintext when encrypted then decrypting recovers the exact message")
    void givenSingleBlockMessage_whenDecrypt_thenOriginalRecovered() {
        // Given
        String message = "Thirty-two byte message for block!!";
        KeyMaterial key = keyGenerator.generateFromSeed("single@block.com");
        byte[] prepared = processor.prepareForEncryption(message);
        // When
        byte[] ciphertext = cipher.encrypt(prepared, key);
        byte[] decrypted = cipher.decrypt(ciphertext, key);
        String recovered = processor.recoverPlaintext(decrypted);
        // Then
        assertEquals(message, recovered, "Decryption must perfectly reverse encryption for one block.");
    }

    @Test
    @DisplayName("Given a multi-block plaintext when encrypted then decrypting recovers the original message")
    void givenMultiBlockMessage_whenDecrypt_thenOriginalRecovered() {
        // Given
        String message = "Hybrid cipher assignments need thorough demonstrations, "
                + "so this sentence intentionally spans more than one block.";
        KeyMaterial key = keyGenerator.generateFromSeed("multi@block.com");
        byte[] prepared = processor.prepareForEncryption(message);
        // When
        byte[] ciphertext = cipher.encrypt(prepared, key);
        byte[] decrypted = cipher.decrypt(ciphertext, key);
        String recovered = processor.recoverPlaintext(decrypted);
        // Then
        assertEquals(message, recovered, "Multi-block decrypt should also match the original text.");
    }
}
