package net.javaguids.hbea.cipher;

import net.javaguids.hbea.keys.KeyMaterial;

public interface CipherEngine {
    // Contract for symmetric encryption engines that work on prepared byte arrays.
    byte[] encrypt(byte[] data, KeyMaterial keyMaterial);

    byte[] decrypt(byte[] data, KeyMaterial keyMaterial);
}
