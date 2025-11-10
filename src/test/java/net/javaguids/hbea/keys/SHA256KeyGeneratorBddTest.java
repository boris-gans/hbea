package net.javaguids.hbea.keys;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class SHA256KeyGeneratorBddTest {
    private final KeyGenerator generator = new SHA256KeyGenerator();

    @Test
    @DisplayName("Given a fixed seed when generating keys then the master and round keys remain deterministic")
    void givenSeed_whenGenerate_thenDeterministicMaterialProduced() {
        // Given
        String seed = "student@example.com";
        // When
        KeyMaterial material = generator.generateFromSeed(seed);
        KeyMaterial materialAgain = generator.generateFromSeed(seed);
        // Then
        assertArrayEquals(hexToBytes("616BB35D31D0A6840D2D5ADFEACDE5979EA99A18AB5FA7BB633460029E20717E"),
                material.getMasterKey(), "Master key should reproducibly match the specified digest.");
        assertArrayEquals(material.getMasterKey(), materialAgain.getMasterKey(),
                "Repeated calls with the same seed must produce identical master keys.");

        byte[][] roundKeys = material.getRoundKeys();
        assertEquals(8, roundKeys.length, "DES-style expansion requires eight round keys.");
        for (byte[] roundKey : roundKeys) {
            assertEquals(6, roundKey.length, "Each round key feeds the 48-bit expansion box.");
        }
        assertArrayEquals(roundKeys, materialAgain.getRoundKeys(),
                "Round key schedule must be deterministic for the same seed.");
    }

    @Test
    @DisplayName("Given two different seeds when generating keys then distinct master keys are produced")
    void givenDifferentSeeds_whenGenerate_thenMaterialDiffers() {
        // Given
        String seedA = "student@example.com";
        String seedB = "other@example.com";
        // When
        KeyMaterial materialA = generator.generateFromSeed(seedA);
        KeyMaterial materialB = generator.generateFromSeed(seedB);
        // Then
        assertNotEquals(bytesToHex(materialA.getMasterKey()), bytesToHex(materialB.getMasterKey()),
                "Unique seeds should lead to unique master keys.");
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
