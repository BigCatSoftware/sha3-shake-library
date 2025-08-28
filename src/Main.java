import java.io.*;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Main class for SHA-3/SHAKE Cryptographic Library
 * TCSS 487 Cryptography Project
 *
 * This application provides command-line interface for:
 * - Computing SHA-3 hashes (224, 256, 384, 512 bits)
 * - Computing SHAKE authentication tags
 * - Symmetric encryption/decryption using SHAKE-128
 *
 * Author: [Your Name Here]
 */
public class Main {

    private static final SecureRandom random = new SecureRandom();

    public static void main(String[] args) {
        if (args.length == 0) {
            printUsage();
            return;
        }

        try {
            String command = args[0].toLowerCase();

            switch (command) {
                case "hash":
                    if (args.length < 3) {
                        System.err.println("Usage: java Main hash <algorithm> <input-file>");
                        System.err.println("Algorithm: sha3-224, sha3-256, sha3-384, sha3-512");
                        return;
                    }
                    computeHash(args[1], args[2]);
                    break;

                case "mac":
                    if (args.length < 5) {
                        System.err.println("Usage: java Main mac <algorithm> <input-file> <passphrase> <tag-length>");
                        System.err.println("Algorithm: shake128, shake256");
                        return;
                    }
                    computeMAC(args[1], args[2], args[3], Integer.parseInt(args[4]));
                    break;

                case "mac-text":
                    if (args.length < 5) {
                        System.err.println("Usage: java Main mac-text <algorithm> <text> <passphrase> <tag-length>");
                        System.err.println("Algorithm: shake128, shake256");
                        return;
                    }
                    computeMACText(args[1], args[2], args[3], Integer.parseInt(args[4]));
                    break;

                case "encrypt":
                    if (args.length < 4) {
                        System.err.println("Usage: java Main encrypt <input-file> <output-file> <passphrase>");
                        return;
                    }
                    encryptFile(args[1], args[2], args[3]);
                    break;

                case "decrypt":
                    if (args.length < 4) {
                        System.err.println("Usage: java Main decrypt <input-file> <output-file> <passphrase>");
                        return;
                    }
                    decryptFile(args[1], args[2], args[3]);
                    break;

                case "test":
                    runTests();
                    break;

                default:
                    System.err.println("Unknown command: " + command);
                    printUsage();
            }
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Compute SHA-3 hash for a file
     */
    private static void computeHash(String algorithm, String filename) throws IOException {
        byte[] data = Files.readAllBytes(Paths.get(filename));
        byte[] hash = null;

        switch (algorithm.toLowerCase()) {
            case "sha3-224":
                hash = SHA3SHAKE.SHA3(224, data, null);
                System.out.println("SHA3-224: " + bytesToHex(hash));
                break;
            case "sha3-256":
                hash = SHA3SHAKE.SHA3(256, data, null);
                System.out.println("SHA3-256: " + bytesToHex(hash));
                break;
            case "sha3-384":
                hash = SHA3SHAKE.SHA3(384, data, null);
                System.out.println("SHA3-384: " + bytesToHex(hash));
                break;
            case "sha3-512":
                hash = SHA3SHAKE.SHA3(512, data, null);
                System.out.println("SHA3-512: " + bytesToHex(hash));
                break;
            default:
                System.err.println("Unknown algorithm: " + algorithm);
                System.err.println("Supported: sha3-224, sha3-256, sha3-384, sha3-512");
        }
    }

    /**
     * Compute SHAKE MAC for a file
     */
    private static void computeMAC(String algorithm, String filename, String passphrase, int tagLength)
            throws IOException {
        byte[] data = Files.readAllBytes(Paths.get(filename));
        computeMACInternal(algorithm, data, passphrase, tagLength);
    }

    /**
     * Compute SHAKE MAC for text input
     */
    private static void computeMACText(String algorithm, String text, String passphrase, int tagLength) {
        byte[] data = text.getBytes();
        computeMACInternal(algorithm, data, passphrase, tagLength);
    }

    /**
     * Internal MAC computation
     */
    private static void computeMACInternal(String algorithm, byte[] data, String passphrase, int tagLength) {
        SHA3SHAKE shake = new SHA3SHAKE();

        int suffix;
        if (algorithm.equalsIgnoreCase("shake128")) {
            suffix = 128;
        } else if (algorithm.equalsIgnoreCase("shake256")) {
            suffix = 256;
        } else {
            System.err.println("Unknown algorithm: " + algorithm);
            System.err.println("Supported: shake128, shake256");
            return;
        }

        // Initialize SHAKE
        shake.init(suffix);

        // Absorb passphrase, data, and tag "T"
        shake.absorb(passphrase.getBytes());
        shake.absorb(data);
        shake.absorb("T".getBytes());

        // Squeeze desired number of bytes
        byte[] tag = shake.squeeze(tagLength);

        System.out.println(algorithm.toUpperCase() + " MAC (" + tagLength + " bytes): " + bytesToHex(tag));
    }

    /**
     * Encrypt a file using SHAKE-128 stream cipher
     */
    private static void encryptFile(String inputFile, String outputFile, String passphrase)
            throws IOException {
        // Read input file
        byte[] plaintext = Files.readAllBytes(Paths.get(inputFile));

        // Generate symmetric key from passphrase (128-bit)
        byte[] key = SHA3SHAKE.SHAKE(128, passphrase.getBytes(), 128, null);

        // Generate random 128-bit nonce
        byte[] nonce = new byte[16];
        random.nextBytes(nonce);

        // Initialize SHAKE-128 for stream cipher
        SHA3SHAKE shake = new SHA3SHAKE();
        shake.init(128);
        shake.absorb(nonce);
        shake.absorb(key);

        // Generate keystream and XOR with plaintext
        byte[] keystream = shake.squeeze(plaintext.length);
        byte[] ciphertext = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            ciphertext[i] = (byte)(plaintext[i] ^ keystream[i]);
        }

        // Compute MAC (bonus)
        SHA3SHAKE macShake = new SHA3SHAKE();
        macShake.init(256); // SHA3-256 for MAC
        macShake.absorb(key);
        macShake.absorb(ciphertext);
        byte[] mac = macShake.digest();

        // Write output: nonce || ciphertext || mac
        try (FileOutputStream fos = new FileOutputStream(outputFile)) {
            fos.write(nonce);
            fos.write(ciphertext);
            fos.write(mac);
        }

        System.out.println("Encryption successful!");
        System.out.println("Output file: " + outputFile);
        System.out.println("Nonce: " + bytesToHex(nonce));
        System.out.println("MAC: " + bytesToHex(mac));
    }

    /**
     * Decrypt a file encrypted with encryptFile
     */
    private static void decryptFile(String inputFile, String outputFile, String passphrase)
            throws IOException {
        // Read encrypted file
        byte[] encryptedData = Files.readAllBytes(Paths.get(inputFile));

        if (encryptedData.length < 48) { // 16 (nonce) + 32 (MAC) minimum
            throw new IOException("Invalid encrypted file format");
        }

        // Extract components
        byte[] nonce = Arrays.copyOfRange(encryptedData, 0, 16);
        byte[] mac = Arrays.copyOfRange(encryptedData, encryptedData.length - 32, encryptedData.length);
        byte[] ciphertext = Arrays.copyOfRange(encryptedData, 16, encryptedData.length - 32);

        // Generate symmetric key from passphrase
        byte[] key = SHA3SHAKE.SHAKE(128, passphrase.getBytes(), 128, null);

        // Verify MAC
        SHA3SHAKE macShake = new SHA3SHAKE();
        macShake.init(256);
        macShake.absorb(key);
        macShake.absorb(ciphertext);
        byte[] computedMac = macShake.digest();

        if (!Arrays.equals(mac, computedMac)) {
            throw new SecurityException("MAC verification failed! Wrong passphrase or corrupted file.");
        }

        // Initialize SHAKE-128 for stream cipher
        SHA3SHAKE shake = new SHA3SHAKE();
        shake.init(128);
        shake.absorb(nonce);
        shake.absorb(key);

        // Generate keystream and XOR with ciphertext
        byte[] keystream = shake.squeeze(ciphertext.length);
        byte[] plaintext = new byte[ciphertext.length];
        for (int i = 0; i < ciphertext.length; i++) {
            plaintext[i] = (byte)(ciphertext[i] ^ keystream[i]);
        }

        // Write decrypted data
        Files.write(Paths.get(outputFile), plaintext);

        System.out.println("Decryption successful!");
        System.out.println("Output file: " + outputFile);
        System.out.println("MAC verified successfully");
    }

    /**
     * Run basic tests
     */
    private static void runTests() {
        System.out.println("Running SHA-3/SHAKE tests...\n");

        // Test SHA3-256
        String testMessage = "abc";
        byte[] hash256 = SHA3SHAKE.SHA3(256, testMessage.getBytes(), null);
        String expected256 = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
        String actual256 = bytesToHex(hash256);

        System.out.println("SHA3-256 test:");
        System.out.println("Input: \"" + testMessage + "\"");
        System.out.println("Expected: " + expected256);
        System.out.println("Actual:   " + actual256);
        System.out.println("Result: " + (expected256.equals(actual256) ? "PASS" : "FAIL"));
        System.out.println();

        // Test SHAKE128
        byte[] shake128 = SHA3SHAKE.SHAKE(128, testMessage.getBytes(), 256, null);
        System.out.println("SHAKE128 test:");
        System.out.println("Input: \"" + testMessage + "\"");
        System.out.println("Output (32 bytes): " + bytesToHex(shake128));
        System.out.println();

        // Test encryption/decryption
        try {
            String plaintext = "Hello, World!";
            String passphrase = "test123";

            // Create temp files
            File tempInput = File.createTempFile("test_input", ".txt");
            File tempEncrypted = File.createTempFile("test_encrypted", ".enc");
            File tempDecrypted = File.createTempFile("test_decrypted", ".txt");

            // Write test data
            Files.write(tempInput.toPath(), plaintext.getBytes());

            // Test encryption
            System.out.println("Encryption/Decryption test:");
            System.out.println("Original: " + plaintext);
            encryptFile(tempInput.getAbsolutePath(), tempEncrypted.getAbsolutePath(), passphrase);

            // Test decryption
            decryptFile(tempEncrypted.getAbsolutePath(), tempDecrypted.getAbsolutePath(), passphrase);
            String decrypted = new String(Files.readAllBytes(tempDecrypted.toPath()));
            System.out.println("Decrypted: " + decrypted);
            System.out.println("Result: " + (plaintext.equals(decrypted) ? "PASS" : "FAIL"));

            // Cleanup
            tempInput.delete();
            tempEncrypted.delete();
            tempDecrypted.delete();

        } catch (Exception e) {
            System.err.println("Encryption test failed: " + e.getMessage());
        }
    }

    /**
     * Print usage information
     */
    private static void printUsage() {
        System.out.println("SHA-3/SHAKE Cryptographic Library");
        System.out.println("Usage:");
        System.out.println("  java Main hash <algorithm> <input-file>");
        System.out.println("    Compute SHA-3 hash (algorithms: sha3-224, sha3-256, sha3-384, sha3-512)");
        System.out.println();
        System.out.println("  java Main mac <algorithm> <input-file> <passphrase> <tag-length>");
        System.out.println("    Compute SHAKE MAC from file (algorithms: shake128, shake256)");
        System.out.println();
        System.out.println("  java Main mac-text <algorithm> <text> <passphrase> <tag-length>");
        System.out.println("    Compute SHAKE MAC from text (algorithms: shake128, shake256)");
        System.out.println();
        System.out.println("  java Main encrypt <input-file> <output-file> <passphrase>");
        System.out.println("    Encrypt file using SHAKE-128 stream cipher");
        System.out.println();
        System.out.println("  java Main decrypt <input-file> <output-file> <passphrase>");
        System.out.println("    Decrypt file encrypted with 'encrypt' command");
        System.out.println();
        System.out.println("  java Main test");
        System.out.println("    Run built-in tests");
    }

    /**
     * Convert byte array to hexadecimal string
     */
    private static String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02x", b & 0xFF));
        }
        return result.toString();
    }

    /**
     * Convert hexadecimal string to byte array
     */
    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }
}