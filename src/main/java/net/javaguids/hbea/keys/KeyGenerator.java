package net.javaguids.hbea.keys;

public interface KeyGenerator {
    // Defines the contract for producing deterministic key material from user input.
    KeyMaterial generateFromSeed(String seed);
}
