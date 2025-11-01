#include <iostream>
#include <iomanip>

// Simplified structures to match Bitcoin Core
struct uint256 {
    unsigned char data[32];
    
    uint256() { memset(data, 0, 32); }
    
    std::string ToString() const {
        std::string result;
        for (int i = 31; i >= 0; i--) {
            char buf[3];
            sprintf(buf, "%02x", data[i]);
            result += buf;
        }
        return result;
    }
};

// Mock the CreateGenesisBlock function behavior
uint256 CalculateGenesisHash(uint32_t nTime, uint32_t nNonce, uint32_t nBits) {
    // This is a simplified version - the actual calculation would involve
    // creating the full block structure and hashing it
    std::cout << "Parameters used:" << std::endl;
    std::cout << "nTime: " << nTime << " (0x" << std::hex << nTime << std::dec << ")" << std::endl;
    std::cout << "nNonce: " << nNonce << " (0x" << std::hex << nNonce << std::dec << ")" << std::endl;
    std::cout << "nBits: 0x" << std::hex << nBits << std::dec << std::endl;
    
    // Return a placeholder - we need to check the actual implementation
    uint256 result;
    return result;
}

int main() {
    std::cout << "Debug: Nanoochain Genesis Block Parameters" << std::endl;
    std::cout << "==========================================" << std::endl;
    
    uint32_t nTime = 1735689600;  // January 1, 2025
    uint32_t nNonce = 5640568;    // Mined nonce
    uint32_t nBits = 0x1d00ffff;  // Difficulty
    
    std::cout << "Expected Merkle Root: e3bc8f36d32a62883143cf97a9f3b0537f473376cf41ab5839101061d114f6cb" << std::endl;
    std::cout << "Expected Genesis Hash: 00000090babd4849d083c837ca648e91ebb9f3f708b2210702523dd03f6c1674" << std::endl;
    std::cout << std::endl;
    
    CalculateGenesisHash(nTime, nNonce, nBits);
    
    std::cout << std::endl;
    std::cout << "The issue might be:" << std::endl;
    std::cout << "1. Different endianness in hash calculation" << std::endl;
    std::cout << "2. Different transaction serialization" << std::endl;
    std::cout << "3. Different block header format" << std::endl;
    std::cout << std::endl;
    std::cout << "Let's check if the mining script and Bitcoin Core use the same format..." << std::endl;
    
    return 0;
}