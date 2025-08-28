/**
 * SHA3SHAKE - Implementation of SHA-3 and SHAKE functions
 * Based on FIPS 202 specification
 *
 * This implementation was developed for TCSS 487
 * Author: Tiger Schueler
 *
 * Attribution: The structure of this implementation was inspired by
 * Markku-Juhani Saarinen's C implementation at:
 * https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.c
 */

public class SHA3SHAKE {

    // Keccak state constants
    private static final int KECCAK_ROUNDS = 24;
    private static final int STATE_SIZE = 200; // bytes (1600 bits)

    // State variables
    private byte[] state;      // 200-byte state array
    private int rate;          // Rate in bytes
    private int capacity;      // Capacity in bytes
    private int suffix;        // SHA-3 suffix (224, 256, 384, 512 for SHA-3; 128, 256 for SHAKE)
    private int pos;           // Current position in state
    private boolean squeezing; // Flag to track if in squeezing phase

    // Round constants for iota step
    private static final long[] ROUND_CONSTANTS = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL,
            0x8000000080008000L, 0x000000000000808bL, 0x0000000080000001L,
            0x8000000080008081L, 0x8000000000008009L, 0x000000000000008aL,
            0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L,
            0x8000000000008003L, 0x8000000000008002L, 0x8000000000000080L,
            0x000000000000800aL, 0x800000008000000aL, 0x8000000080008081L,
            0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };

    // Rotation offsets for rho step
    private static final int[] ROTATION_OFFSETS = {
            0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
            25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14
    };

    /**
     * Constructor
     */
    public SHA3SHAKE() {
        this.state = new byte[STATE_SIZE];
        this.squeezing = false;
    }

    /**
     * Initialize the SHA-3/SHAKE sponge.
     * The suffix must be one of 224, 256, 384, or 512 for SHA-3,
     * or one of 128 or 256 for SHAKE.
     * @param suffix SHA-3/SHAKE suffix (SHA-3 digest bitlength = suffix, SHAKE sec level = suffix)
     */
    public void init(int suffix) {
        // Clear state
        for (int i = 0; i < STATE_SIZE; i++) {
            state[i] = 0;
        }

        this.suffix = suffix;
        this.pos = 0;
        this.squeezing = false;

        // Set rate and capacity based on suffix
        switch (suffix) {
            case 224:
                this.rate = 144;
                this.capacity = 56;
                break;
            case 256:
                this.rate = 136;
                this.capacity = 64;
                break;
            case 384:
                this.rate = 104;
                this.capacity = 96;
                break;
            case 512:
                this.rate = 72;
                this.capacity = 128;
                break;
            case 128: // SHAKE128
                this.rate = 168;
                this.capacity = 32;
                break;
            default:
                throw new IllegalArgumentException("Invalid suffix: " + suffix);
        }
    }

    /**
     * Keccak-f[1600] permutation
     */
    private void keccakF1600() {
        long[] stateAsLongs = new long[25];

        // Convert byte array to long array
        for (int i = 0; i < 25; i++) {
            stateAsLongs[i] = bytesToLong(state, i * 8);
        }

        // Perform 24 rounds
        for (int round = 0; round < KECCAK_ROUNDS; round++) {
            // Theta step
            long[] c = new long[5];
            for (int x = 0; x < 5; x++) {
                c[x] = stateAsLongs[x] ^ stateAsLongs[x + 5] ^ stateAsLongs[x + 10] ^
                        stateAsLongs[x + 15] ^ stateAsLongs[x + 20];
            }

            long[] d = new long[5];
            for (int x = 0; x < 5; x++) {
                d[x] = c[(x + 4) % 5] ^ rotateLeft(c[(x + 1) % 5], 1);
            }

            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    stateAsLongs[y * 5 + x] ^= d[x];
                }
            }

            // Rho and Pi steps
            long[] b = new long[25];
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    int index = y * 5 + x;
                    b[y * 5 + x] = rotateLeft(stateAsLongs[index],
                            ROTATION_OFFSETS[index]);
                }
            }

            // Apply Pi permutation
            long[] temp = new long[25];
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    temp[y * 5 + x] = b[x * 5 + ((x + 3 * y) % 5)];
                }
            }

            // Chi step
            for (int y = 0; y < 5; y++) {
                long[] row = new long[5];
                for (int x = 0; x < 5; x++) {
                    row[x] = temp[y * 5 + x];
                }
                for (int x = 0; x < 5; x++) {
                    stateAsLongs[y * 5 + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
                }
            }

            // Iota step
            stateAsLongs[0] ^= ROUND_CONSTANTS[round];
        }

        // Convert back to byte array
        for (int i = 0; i < 25; i++) {
            longToBytes(stateAsLongs[i], state, i * 8);
        }
    }

    /**
     * Update the SHAKE sponge with a byte-oriented data chunk.
     * @param data byte-oriented data buffer
     * @param pos initial index to hash from
     * @param len byte count on the buffer
     */
    public void absorb(byte[] data, int pos, int len) {
        if (squeezing) {
            throw new IllegalStateException("Cannot absorb after squeezing");
        }

        for (int i = 0; i < len; i++) {
            state[this.pos++] ^= data[pos + i];
            if (this.pos >= rate) {
                keccakF1600();
                this.pos = 0;
            }
        }
    }

    /**
     * Update the SHAKE sponge with a byte-oriented data chunk.
     * @param data byte-oriented data buffer
     * @param len byte count on the buffer (starting at index 0)
     */
    public void absorb(byte[] data, int len) {
        absorb(data, 0, len);
    }

    /**
     * Update the SHAKE sponge with a byte-oriented data chunk.
     * @param data byte-oriented data buffer
     */
    public void absorb(byte[] data) {
        absorb(data, 0, data.length);
    }

    /**
     * Finalize absorption and prepare for squeezing
     */
    private void finalize(byte padByte) {
        state[pos] ^= padByte;
        state[rate - 1] ^= 0x80;
        keccakF1600();
        pos = 0;
        squeezing = true;
    }

    /**
     * Squeeze a chunk of hashed bytes from the sponge.
     * Call this method as many times as needed to extract the total desired number of bytes.
     * @param out hash value buffer
     * @param len desired number of squeezed bytes
     * @return the out buffer containing the desired hash value
     */
    public byte[] squeeze(byte[] out, int len) {
        if (!squeezing) {
            // For SHAKE functions
            if (suffix == 128 || suffix == 256) {
                finalize((byte)0x1F);
            } else {
                throw new IllegalStateException("Must call digest() for SHA-3 functions");
            }
        }

        for (int i = 0; i < len; i++) {
            if (pos >= rate) {
                keccakF1600();
                pos = 0;
            }
            out[i] = state[pos++];
        }

        return out;
    }

    /**
     * Squeeze a chunk of hashed bytes from the sponge.
     * Call this method as many times as needed to extract the total desired number of bytes.
     * @param len desired number of squeezed bytes
     * @return newly allocated buffer containing the desired hash value
     */
    public byte[] squeeze(int len) {
        byte[] out = new byte[len];
        return squeeze(out, len);
    }

    /**
     * Squeeze a whole SHA-3 digest of hashed bytes from the sponge.
     * @param out hash value buffer
     * @return the out buffer containing the desired hash value
     */
    public byte[] digest(byte[] out) {
        if (squeezing) {
            throw new IllegalStateException("Already squeezing");
        }

        // SHA-3 functions use padding 0x06
        finalize((byte)0x06);

        // Output length is suffix bits
        int outputLen = suffix / 8;
        if (out.length < outputLen) {
            throw new IllegalArgumentException("Output buffer too small");
        }

        for (int i = 0; i < outputLen; i++) {
            if (pos >= rate) {
                keccakF1600();
                pos = 0;
            }
            out[i] = state[pos++];
        }

        return out;
    }

    /**
     * Squeeze a whole SHA-3 digest of hashed bytes from the sponge.
     * @return the desired hash value on a newly allocated byte array
     */
    public byte[] digest() {
        int outputLen = suffix / 8;
        byte[] out = new byte[outputLen];
        return digest(out);
    }

    /**
     * Compute the streamlined SHA-3-<224,256,384,512> on input X.
     * @param suffix desired output length in bits (one of 224, 256, 384, 512)
     * @param X data to be hashed
     * @param out hash value buffer (if null, this method allocates it with the required size)
     * @return the out buffer containing the desired hash value.
     */
    public static byte[] SHA3(int suffix, byte[] X, byte[] out) {
        SHA3SHAKE sha3 = new SHA3SHAKE();
        sha3.init(suffix);
        sha3.absorb(X);

        if (out == null) {
            out = new byte[suffix / 8];
        }

        return sha3.digest(out);
    }

    /**
     * Compute the streamlined SHAKE-<128,256> on input X with output bitlength L.
     * @param suffix desired security level (either 128 or 256)
     * @param X data to be hashed
     * @param L desired output length in bits (must be a multiple of 8)
     * @param out hash value buffer (if null, this method allocates it with the required size)
     * @return the out buffer containing the desired hash value.
     */
    public static byte[] SHAKE(int suffix, byte[] X, int L, byte[] out) {
        if (L % 8 != 0) {
            throw new IllegalArgumentException("Output length must be multiple of 8");
        }

        SHA3SHAKE shake = new SHA3SHAKE();
        shake.init(suffix);
        shake.absorb(X);

        if (out == null) {
            out = new byte[L / 8];
        }

        return shake.squeeze(out, L / 8);
    }

    // Helper methods

    private static long bytesToLong(byte[] bytes, int offset) {
        long result = 0;
        for (int i = 0; i < 8; i++) {
            result |= ((long)(bytes[offset + i] & 0xFF)) << (i * 8);
        }
        return result;
    }

    private static void longToBytes(long value, byte[] bytes, int offset) {
        for (int i = 0; i < 8; i++) {
            bytes[offset + i] = (byte)(value >>> (i * 8));
        }
    }

    private static long rotateLeft(long value, int shift) {
        return (value << shift) | (value >>> (64 - shift));
    }
}