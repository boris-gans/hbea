package net.javaguids.hbea.cipher;

import net.javaguids.hbea.keys.KeyGenerator;
import net.javaguids.hbea.keys.KeyMaterial;
import net.javaguids.hbea.keys.SHA256KeyGenerator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class HybridBlockCipherRoundTest {
    private static final String SEED = "student@example.com";
    private static final byte[] BLOCK = "ABCDEFGH".getBytes(StandardCharsets.UTF_8);
    private final KeyGenerator keyGenerator = new SHA256KeyGenerator();
    private final KeyMaterial keyMaterial = keyGenerator.generateFromSeed(SEED);

    @Test
    @DisplayName("Round 1 vector: single-round encryption matches the expected reference block")
    void singleRoundProducesExpectedCiphertext() {
        HybridBlockCipher cipher = new HybridBlockCipher(8, 1);
        byte[] ciphertext = cipher.encrypt(BLOCK, keyMaterial);
        assertArrayEquals(hexToBytes("551642401053425C"), ciphertext,
                "Reference vector keeps the first round logic in check.");
    }

    @Test
    @DisplayName("Round progression: two rounds produce the expected block and differ from round one output")
    void twoRoundsProduceDifferentExpectedCiphertext() {
        HybridBlockCipher oneRound = new HybridBlockCipher(8, 1);
        HybridBlockCipher twoRound = new HybridBlockCipher(8, 2);
        byte[] roundOne = oneRound.encrypt(BLOCK, keyMaterial);
        byte[] roundTwo = twoRound.encrypt(BLOCK, keyMaterial);

        assertNotEquals(bytesToHex(roundOne), bytesToHex(roundTwo), "Each added round should change the block.");
        assertArrayEquals(hexToBytes("EB3D95D534A2D1FD"), roundTwo,
                "Pre-computed vector verifies the correctness of the second round.");
    }

    private static byte[] hexToBytes(String hex) {
        byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            bytes[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        }
        return bytes;
    }

    private static String bytesToHex(byte[] data) {
        StringBuilder builder = new StringBuilder(data.length * 2);
        for (byte b : data) {
            builder.append(String.format("%02X", b));
        }
        return builder.toString();
    }
}
