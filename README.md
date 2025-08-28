# SHA3-SHAKE Cryptographic Library

A production-grade Java implementation of SHA-3 hash functions and SHAKE algorithms following the FIPS 202 specification.

## Features

- **SHA-3 Hash Functions**: SHA3-224, SHA3-256, SHA3-384, SHA3-512
- **SHAKE Functions**: SHAKE-128, SHAKE-256 with variable output length
- **Message Authentication**: SHAKE-based MAC generation and verification
- **Symmetric Encryption**: SHAKE-128 stream cipher with authenticated encryption
- **Command Line Interface**: Full CLI for file operations and testing
- **Comprehensive Testing**: NIST test vectors, edge cases, and performance benchmarks

## Standards Compliance

This implementation follows the FIPS 202 specification for SHA-3 and SHAKE algorithms, ensuring compatibility with standardized cryptographic systems.

## Usage

### Compilation
```bash
javac SHA3SHAKE.java Main.java
```

### Hash Computation
```bash
# Compute SHA-3 hash of a file
java Main hash sha3-256 input.txt
```

### MAC Generation
```bash
# Generate SHAKE-based authentication tag
java Main mac shake128 document.txt "passphrase" 32
```

### File Encryption/Decryption
```bash
# Encrypt file with passphrase
java Main encrypt plaintext.txt encrypted.enc "password"

# Decrypt encrypted file
java Main decrypt encrypted.enc decrypted.txt "password"
```

### Run Test Suite
```bash
# Execute comprehensive test suite
./testing_script.sh
```

## Implementation Details

- **Keccak-f[1600] Permutation**: Optimized implementation with proper state management
- **Sponge Construction**: Absorb/squeeze pattern with configurable rate and capacity
- **Security Features**: MAC verification, tamper detection, secure random nonce generation
- **Error Handling**: Comprehensive input validation and exception handling

## Technical Architecture

The library implements the Keccak sponge function with:
- 24-round permutation function
- Configurable absorption rate based on security level
- Support for both fixed-length (SHA-3) and variable-length (SHAKE) outputs
- Authenticated encryption using encrypt-then-MAC construction

## Testing

The included test suite validates:
- NIST standard test vectors for SHA3-256
- All hash function variants
- MAC generation and verification
- Encryption/decryption round-trip testing
- Edge cases and error conditions
- Performance benchmarking

## Author

Tiger Schueler - B.S. Computer Science & Systems, University of Washington Tacoma

## License

This project was developed for educational purposes as part of TCSS 487 Cryptography coursework.
