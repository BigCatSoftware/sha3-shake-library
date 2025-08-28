#!/bin/bash

#################################################
# SHA-3/SHAKE Cryptographic Library Test Suite  #
# TCSS 487 Cryptography Project                 #
#################################################

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# Test counters
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_TOTAL=0

# Function to print colored output
print_header() {
    echo -e "\n${BLUE}${BOLD}===============================================================${NC}"
    echo -e "${CYAN}${BOLD}  $1${NC}"
    echo -e "${BLUE}${BOLD}===============================================================${NC}"
}

print_subheader() {
    echo -e "\n${MAGENTA}> $1${NC}"
    echo -e "${MAGENTA}$(printf '─%.0s' {1..60})${NC}"
}

print_success() {
    echo -e "${GREEN}PASS: $1${NC}"
    ((TESTS_PASSED++))
    ((TESTS_TOTAL++))
}

print_error() {
    echo -e "${RED}FAIL: $1${NC}"
    ((TESTS_FAILED++))
    ((TESTS_TOTAL++))
}

print_info() {
    echo -e "${YELLOW}INFO: $1${NC}"
}

print_result() {
    echo -e "${CYAN}-> Result: $1${NC}"
}

# Function to check if command succeeded
check_result() {
    if [ $? -eq 0 ]; then
        print_success "$1"
        return 0
    else
        print_error "$1"
        return 1
    fi
}

# Start of script
clear
echo -e "${BOLD}"
echo "==============================================================="
echo "        SHA-3/SHAKE CRYPTOGRAPHIC LIBRARY TEST SUITE           "
echo "              TCSS 487 - Cryptography Project                  "
echo "==============================================================="
echo -e "${NC}"

# Check if Java is installed
print_header "ENVIRONMENT CHECK"
echo -n "Checking Java installation... "
if command -v java &> /dev/null && command -v javac &> /dev/null; then
    print_success "Java is installed"
    java -version 2>&1 | head -n 1
    javac -version 2>&1
else
    print_error "Java is not installed!"
    echo "Please install Java first with: sudo apt install openjdk-17-jdk-headless"
    exit 1
fi

# Compile Java files
print_header "COMPILATION"
echo "Compiling Java source files..."
javac SHA3SHAKE.java Main.java 2>&1
check_result "Compilation successful"

if [ $? -ne 0 ]; then
    echo "Compilation failed! Please check your Java files."
    exit 1
fi

# Create test files
print_header "TEST FILE PREPARATION"
print_info "Creating test files..."

# Create various test files
echo "Hello, World!" > test.txt
check_result "Created test.txt"

echo -n "abc" > abc.txt
check_result "Created abc.txt (for NIST vector test)"

echo "The quick brown fox jumps over the lazy dog" > fox.txt
check_result "Created fox.txt"

echo -n "" > empty.txt
check_result "Created empty.txt"

# Create a file with special characters
echo "Test@123!#\$%^&*()" > special.txt
check_result "Created special.txt"

# Create a larger file
for i in {1..100}; do
    echo "Line $i: Lorem ipsum dolor sit amet, consectetur adipiscing elit." >> large.txt
done
check_result "Created large.txt (100 lines)"

# Create binary file with random data
head -c 1024 /dev/urandom > binary.dat
check_result "Created binary.dat (1KB random data)"

echo -e "${GREEN}All test files created successfully!${NC}"

# Run built-in tests
print_header "BUILT-IN TEST SUITE"
print_info "Running built-in tests..."
echo
java Main test
check_result "Built-in tests completed"

# Test SHA-3 Hash Functions
print_header "SHA-3 HASH FUNCTIONS (Required: 10 points)"

print_subheader "SHA3-256 Tests"
echo "Testing SHA3-256 with 'abc' (NIST test vector)..."
OUTPUT=$(java Main hash sha3-256 abc.txt 2>&1)
echo "$OUTPUT"
if echo "$OUTPUT" | grep -q "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"; then
    print_success "SHA3-256 NIST vector matches!"
else
    print_error "SHA3-256 NIST vector mismatch!"
fi

echo -e "\nTesting SHA3-256 with empty file..."
java Main hash sha3-256 empty.txt
check_result "SHA3-256 empty file test"

echo -e "\nTesting SHA3-256 with large file..."
java Main hash sha3-256 large.txt
check_result "SHA3-256 large file test"

print_subheader "SHA3-512 Tests"
echo "Testing SHA3-512..."
java Main hash sha3-512 test.txt
check_result "SHA3-512 test"

print_subheader "SHA3-224 and SHA3-384 (Bonus: 2 points)"
echo "Testing SHA3-224..."
java Main hash sha3-224 test.txt
check_result "SHA3-224 test (bonus)"

echo -e "\nTesting SHA3-384..."
java Main hash sha3-384 test.txt
check_result "SHA3-384 test (bonus)"

# Test SHAKE MACs
print_header "SHAKE AUTHENTICATION TAGS (Required: 10 points)"

print_subheader "SHAKE-128 MAC Tests"
echo "Testing SHAKE-128 MAC with 32-byte output..."
java Main mac shake128 test.txt "mypassword" 32
check_result "SHAKE-128 32-byte MAC"

echo -e "\nTesting SHAKE-128 MAC with 64-byte output..."
java Main mac shake128 test.txt "mypassword" 64
check_result "SHAKE-128 64-byte MAC"

echo -e "\nTesting SHAKE-128 MAC with different passphrase..."
java Main mac shake128 test.txt "differentpass" 32
check_result "SHAKE-128 different passphrase"

print_subheader "SHAKE-256 MAC Tests"
echo "Testing SHAKE-256 MAC with 32-byte output..."
java Main mac shake256 test.txt "securepass" 32
check_result "SHAKE-256 32-byte MAC"

echo -e "\nTesting SHAKE-256 MAC with 128-byte output..."
java Main mac shake256 test.txt "securepass" 128
check_result "SHAKE-256 128-byte MAC"

print_subheader "Text Input MAC (Bonus: 2 points)"
echo "Testing SHAKE-128 MAC with direct text input..."
java Main mac-text shake128 "Hello, World!" "textpass" 32
check_result "SHAKE-128 text MAC (bonus)"

echo -e "\nTesting SHAKE-256 MAC with direct text input..."
java Main mac-text shake256 "This is a test message" "textpass" 64
check_result "SHAKE-256 text MAC (bonus)"

# Test Encryption and Decryption
print_header "SYMMETRIC ENCRYPTION (Required: 10 points)"

print_subheader "Basic Encryption Test"
echo "Encrypting test.txt..."
java Main encrypt test.txt encrypted.enc "password123"
check_result "File encryption"

if [ -f encrypted.enc ]; then
    print_success "Encrypted file created"
    echo "Encrypted file size: $(stat -c%s encrypted.enc) bytes"
else
    print_error "Encrypted file not created"
fi

print_subheader "Multiple File Encryption"
echo -e "\nEncrypting different files..."
java Main encrypt fox.txt fox.enc "foxpass"
check_result "Encrypt fox.txt"

java Main encrypt special.txt special.enc "special!pass"
check_result "Encrypt special characters file"

java Main encrypt binary.dat binary.enc "binarypass"
check_result "Encrypt binary file"

print_header "SYMMETRIC DECRYPTION (Required: 10 points)"

print_subheader "Basic Decryption Test"
echo "Decrypting encrypted.enc..."
java Main decrypt encrypted.enc decrypted.txt "password123"
check_result "File decryption"

echo -e "\nVerifying decryption matches original..."
if diff -q test.txt decrypted.txt > /dev/null 2>&1; then
    print_success "Decrypted file matches original!"
else
    print_error "Decrypted file does not match original!"
    echo "Differences:"
    diff test.txt decrypted.txt
fi

print_subheader "Multiple File Decryption"
echo -e "\nDecrypting fox.enc..."
java Main decrypt fox.enc fox.dec "foxpass"
if diff -q fox.txt fox.dec > /dev/null 2>&1; then
    print_success "Fox file decrypted correctly"
else
    print_error "Fox file decryption failed"
fi

echo -e "\nDecrypting special.enc..."
java Main decrypt special.enc special.dec "special!pass"
if diff -q special.txt special.dec > /dev/null 2>&1; then
    print_success "Special characters file decrypted correctly"
else
    print_error "Special characters file decryption failed"
fi

echo -e "\nDecrypting binary.enc..."
java Main decrypt binary.enc binary.dec "binarypass"
if diff -q binary.dat binary.dec > /dev/null 2>&1; then
    print_success "Binary file decrypted correctly"
else
    print_error "Binary file decryption failed"
fi

print_header "MAC VERIFICATION (Bonus: 3+3 points)"

print_subheader "Wrong Password Test (Should Fail)"
echo "Testing decryption with wrong password..."
java Main decrypt encrypted.enc wrongpass.txt "wrongpassword" 2>&1 | grep -q "MAC verification failed"
if [ $? -eq 0 ]; then
    print_success "MAC verification correctly rejected wrong password (bonus)"
else
    print_error "MAC verification did not detect wrong password"
fi

print_subheader "Tampered File Test (Should Fail)"
echo "Creating tampered encrypted file..."
cp encrypted.enc tampered.enc
# Modify a byte in the middle of the file
dd if=/dev/urandom of=tampered.enc bs=1 count=1 seek=50 conv=notrunc 2>/dev/null
echo "Testing decryption of tampered file..."
java Main decrypt tampered.enc tampered.txt "password123" 2>&1 | grep -q "MAC verification failed"
if [ $? -eq 0 ]; then
    print_success "MAC verification correctly detected tampering (bonus)"
else
    print_error "MAC verification did not detect tampering"
fi

# Performance Tests
print_header "PERFORMANCE TESTS (Optional)"

print_subheader "Hash Performance"
echo "Creating 10MB test file..."
dd if=/dev/urandom of=large_perf.dat bs=1M count=10 2>/dev/null
echo "Hashing 10MB file with SHA3-256..."
START=$(date +%s%N)
java Main hash sha3-256 large_perf.dat > /dev/null 2>&1
END=$(date +%s%N)
ELAPSED=$((($END - $START)/1000000))
print_info "SHA3-256 on 10MB: ${ELAPSED}ms"

print_subheader "Encryption Performance"
echo "Encrypting 10MB file..."
START=$(date +%s%N)
java Main encrypt large_perf.dat large_perf.enc "perfpass" > /dev/null 2>&1
END=$(date +%s%N)
ELAPSED=$((($END - $START)/1000000))
print_info "Encryption of 10MB: ${ELAPSED}ms"

# Edge Cases
print_header "EDGE CASE TESTS"

print_subheader "Empty File Tests"
echo "Hashing empty file..."
java Main hash sha3-256 empty.txt
check_result "Hash empty file"

echo -e "\nEncrypting empty file..."
java Main encrypt empty.txt empty.enc "emptypass"
check_result "Encrypt empty file"

echo -e "\nDecrypting empty file..."
java Main decrypt empty.enc empty.dec "emptypass"
check_result "Decrypt empty file"

print_subheader "Long Passphrase Test"
LONG_PASS="ThisIsAVeryLongPassphraseThatExceeds64CharactersToTestHowTheSystemHandlesIt123456789"
echo "Testing with very long passphrase..."
java Main encrypt test.txt longpass.enc "$LONG_PASS"
java Main decrypt longpass.enc longpass.dec "$LONG_PASS"
if diff -q test.txt longpass.dec > /dev/null 2>&1; then
    print_success "Long passphrase handled correctly"
else
    print_error "Long passphrase test failed"
fi

# Summary
print_header "TEST SUMMARY"
echo -e "${BOLD}Total Tests Run: $TESTS_TOTAL${NC}"
echo -e "${GREEN}${BOLD}Tests Passed: $TESTS_PASSED${NC}"
echo -e "${RED}${BOLD}Tests Failed: $TESTS_FAILED${NC}"

if [ $TESTS_FAILED -eq 0 ]; then
    echo -e "\n${GREEN}${BOLD}ALL TESTS PASSED!${NC}"
    EXIT_CODE=0
else
    echo -e "\n${RED}${BOLD}WARNING: SOME TESTS FAILED${NC}"
    echo -e "${YELLOW}Please review the failed tests above.${NC}"
    EXIT_CODE=1
fi

# Cleanup
print_header "CLEANUP"
echo "Cleaning up test files..."
rm -f test.txt abc.txt fox.txt empty.txt special.txt large.txt binary.dat
rm -f *.enc *.dec tampered.enc large_perf.dat
print_info "Test files cleaned up"

echo -e "\n${BLUE}${BOLD}===============================================================${NC}"
echo -e "${CYAN}${BOLD}                    Test Suite Completed                     ${NC}"
echo -e "${BLUE}${BOLD}===============================================================${NC}\n"

exit $EXIT_CODE