package net.javaguids.hbea;

import net.javaguids.hbea.cipher.CipherEngine;
import net.javaguids.hbea.cipher.HybridBlockCipher;
import net.javaguids.hbea.io.InputFileHelper;
import net.javaguids.hbea.keys.KeyGenerator;
import net.javaguids.hbea.keys.KeyMaterial;
import net.javaguids.hbea.keys.SHA256KeyGenerator;
import net.javaguids.hbea.message.BasicMessageProcessor;
import net.javaguids.hbea.message.MessageProcessor;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Scanner;

public final class Main {
    // Provides a lightweight CLI runner that showcases key generation, processing, encryption, and decryption.
    private static final int BLOCK_SIZE = 32;
    private static final int ROUNDS = 6;

    private Main() {
    }

    public static void main(String[] args) {
        // Start of message processing, scans for all files in the inputs directory
        Scanner scanner = new Scanner(System.in);
        InputFileHelper fileHelper = new InputFileHelper(Paths.get("inputs"));
        List<Path> files = fileHelper.listInputFiles();

        if (files.isEmpty()) {
            System.out.println("No input files found in the inputs directory.");
            System.out.println("Add .txt files to inputs/ and run the program again.");
            return;
        }

        // Allow user to pick one file
        System.out.println("Available input files:");
        displayFileOptions(files);
        Path selectedFile = promptForFileSelection(scanner, files);
        System.out.println("Selected input: " + selectedFile.getFileName());

        // Have the user define the seed
        System.out.print("Enter a key seed (email or phrase): ");
        String seed = scanner.nextLine();

        // Process the message and split it up into its
        KeyGenerator keyGenerator = new SHA256KeyGenerator();
        MessageProcessor processor = new BasicMessageProcessor(BLOCK_SIZE);
        CipherEngine cipherEngine = new HybridBlockCipher(BLOCK_SIZE, ROUNDS);

        KeyMaterial keyMaterial = keyGenerator.generateFromSeed(seed);
        String originalMessage = fileHelper.readFile(selectedFile);
        byte[] preparedMessage = processor.prepareForEncryption(originalMessage);

        System.out.println("\n--- Key Generation ---");
        System.out.println("Master key (hex): " + toHex(keyMaterial.getMasterKey()));

        System.out.println("\n--- Message Processing ---");
        System.out.println("Original message length: " + originalMessage.length() + " chars");
        System.out.println("Prepared blocks: " + preparedMessage.length / processor.blockSize());

        System.out.println("\n--- Encryption ---");
        byte[] cipherText = cipherEngine.encrypt(preparedMessage, keyMaterial);
        System.out.println("Ciphertext (hex): " + toHex(cipherText));

        System.out.println("\n--- Decryption ---");
        byte[] decrypted = cipherEngine.decrypt(cipherText, keyMaterial);
        String recovered = processor.recoverPlaintext(decrypted);
        System.out.println("Recovered message:\n" + recovered);
    }

    private static void displayFileOptions(List<Path> files) {
        for (int i = 0; i < files.size(); i++) {
            System.out.printf("%d) %s%n", i + 1, files.get(i).getFileName());
        }
    }

    private static Path promptForFileSelection(Scanner scanner, List<Path> files) {
        while (true) {
            System.out.print("Choose a file number to process: ");
            String input = scanner.nextLine();
            try {
                int index = Integer.parseInt(input);
                if (index >= 1 && index <= files.size()) {
                    return files.get(index - 1);
                }
            } catch (NumberFormatException ignored) {
                System.out.println("Please enter a valid number.");
            }
            System.out.println("Selection out of range, try again.");
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder builder = new StringBuilder(data.length * 2);
        for (byte datum : data) {
            builder.append(String.format("%02X", datum));
        }
        return builder.toString();
    }
}
