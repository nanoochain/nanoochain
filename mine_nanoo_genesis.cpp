#include <iostream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <vector>

// Simplified Bitcoin-style structures for mining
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
    
    bool operator<(const uint256& target) const {
        for (int i = 31; i >= 0; i--) {
            if (data[i] < target.data[i]) return true;
            if (data[i] > target.data[i]) return false;
        }
        return false;
    }
};

// Simplified SHA256 implementation (you'd normally use a proper crypto library)
#include <openssl/sha.h>

uint256 Hash(const std::vector<unsigned char>& data) {
    uint256 result;
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data.data(), data.size());
    SHA256_Final(result.data, &sha256);
    return result;
}

uint256 DoubleHash(const std::vector<unsigned char>& data) {
    uint256 hash1 = Hash(data);
    std::vector<unsigned char> hash1_vec(hash1.data, hash1.data + 32);
    return Hash(hash1_vec);
}

// Convert difficulty bits to target
uint256 BitsToTarget(uint32_t nBits) {
    uint256 target;
    int nShift = (nBits >> 24) & 0xff;
    target.data[0] = (nBits >> 16) & 0xff;
    target.data[1] = (nBits >> 8) & 0xff;
    target.data[2] = nBits & 0xff;
    
    if (nShift <= 3) {
        for (int i = 0; i < 3 - nShift; i++) {
            target.data[i] = target.data[i + nShift];
        }
        for (int i = 3 - nShift; i < 32; i++) {
            target.data[i] = 0;
        }
    } else {
        for (int i = 31; i >= nShift - 3; i--) {
            target.data[i] = target.data[i - (nShift - 3)];
        }
        for (int i = 0; i < nShift - 3; i++) {
            target.data[i] = 0;
        }
    }
    
    return target;
}

// Serialize transaction for Nanoochain genesis
std::vector<unsigned char> SerializeGenesisTransaction() {
    std::vector<unsigned char> tx;
    
    // Version (4 bytes, little endian)
    tx.push_back(0x01); tx.push_back(0x00); tx.push_back(0x00); tx.push_back(0x00);
    
    // Input count (1 byte)
    tx.push_back(0x01);
    
    // Input: Previous output hash (32 bytes of zeros)
    for (int i = 0; i < 32; i++) tx.push_back(0x00);
    
    // Input: Previous output index (4 bytes, all 0xFF)
    tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF);
    
    // Input: Script length and script
    const char* timestamp = "01/Jan/2025 Nanoochain Genesis - The Future of Nano Transactions";
    size_t timestamp_len = strlen(timestamp);
    
    // Script: OP_PUSHDATA(486604799) + OP_PUSHDATA(4) + timestamp
    std::vector<unsigned char> script;
    
    // Push 486604799 (0x1d00ffff in little endian)
    script.push_back(0x04); // Push 4 bytes
    script.push_back(0xff); script.push_back(0xff); script.push_back(0x00); script.push_back(0x1d);
    
    // Push 4
    script.push_back(0x01); // Push 1 byte
    script.push_back(0x04);
    
    // Push timestamp
    script.push_back(timestamp_len); // Push timestamp length
    for (size_t i = 0; i < timestamp_len; i++) {
        script.push_back(timestamp[i]);
    }
    
    // Script length
    tx.push_back(script.size());
    tx.insert(tx.end(), script.begin(), script.end());
    
    // Input: Sequence (4 bytes, all 0xFF)
    tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF);
    
    // Output count (1 byte)
    tx.push_back(0x01);
    
    // Output: Value (8 bytes, 25 * 100000000 satoshis = 2500000000)
    uint64_t value = 2500000000ULL;
    for (int i = 0; i < 8; i++) {
        tx.push_back((value >> (i * 8)) & 0xFF);
    }
    
    // Output: Script (public key + OP_CHECKSIG)
    std::vector<unsigned char> pubkey_hex = {
        0x04, 0x67, 0x8a, 0xfd, 0xb0, 0xfe, 0x55, 0x48, 0x27, 0x19, 0x67, 0xf1, 0xa6, 0x71, 0x30, 0xb7,
        0x10, 0x5c, 0xd6, 0xa8, 0x28, 0xe0, 0x39, 0x09, 0xa6, 0x79, 0x62, 0xe0, 0xea, 0x1f, 0x61, 0xde,
        0xb6, 0x49, 0xf6, 0xbc, 0x3f, 0x4c, 0xef, 0x38, 0xc4, 0xf3, 0x55, 0x04, 0xe5, 0x1e, 0xc1, 0x12,
        0xde, 0x5c, 0x38, 0x4d, 0xf7, 0xba, 0x0b, 0x8d, 0x57, 0x8a, 0x4c, 0x70, 0x2b, 0x6b, 0xf1, 0x1d, 0x5f
    };
    
    // Output script length (65 bytes pubkey + 1 byte OP_CHECKSIG)
    tx.push_back(66);
    tx.insert(tx.end(), pubkey_hex.begin(), pubkey_hex.end());
    tx.push_back(0xAC); // OP_CHECKSIG
    
    // Lock time (4 bytes)
    tx.push_back(0x00); tx.push_back(0x00); tx.push_back(0x00); tx.push_back(0x00);
    
    return tx;
}

// Serialize block header
std::vector<unsigned char> SerializeBlockHeader(uint32_t nTime, uint32_t nNonce, uint32_t nBits, const uint256& merkleRoot) {
    std::vector<unsigned char> header;
    
    // Version (4 bytes, little endian)
    header.push_back(0x01); header.push_back(0x00); header.push_back(0x00); header.push_back(0x00);
    
    // Previous block hash (32 bytes of zeros)
    for (int i = 0; i < 32; i++) header.push_back(0x00);
    
    // Merkle root (32 bytes, little endian)
    for (int i = 0; i < 32; i++) {
        header.push_back(merkleRoot.data[i]);
    }
    
    // Timestamp (4 bytes, little endian)
    for (int i = 0; i < 4; i++) {
        header.push_back((nTime >> (i * 8)) & 0xFF);
    }
    
    // Bits (4 bytes, little endian)
    for (int i = 0; i < 4; i++) {
        header.push_back((nBits >> (i * 8)) & 0xFF);
    }
    
    // Nonce (4 bytes, little endian)
    for (int i = 0; i < 4; i++) {
        header.push_back((nNonce >> (i * 8)) & 0xFF);
    }
    
    return header;
}

int main() {
    std::cout << "Mining Nanoochain Genesis Block..." << std::endl;
    std::cout << "Timestamp: January 1, 2025 (1735689600)" << std::endl;
    std::cout << "Difficulty: 0x1d00ffff" << std::endl;
    std::cout << "Reward: 25 NANOO" << std::endl;
    std::cout << "Message: \"01/Jan/2025 Nanoochain Genesis - The Future of Nano Transactions\"" << std::endl;
    std::cout << std::endl;
    
    // Genesis parameters
    uint32_t nTime = 1735689600;  // January 1, 2025
    uint32_t nBits = 0x1d00ffff;  // Difficulty
    uint32_t nVersion = 1;
    
    // Calculate target from difficulty bits
    uint256 target = BitsToTarget(nBits);
    std::cout << "Target: " << target.ToString() << std::endl;
    
    // Create genesis transaction
    std::vector<unsigned char> tx = SerializeGenesisTransaction();
    
    // Calculate Merkle root (for single transaction, it's just the transaction hash)
    uint256 merkleRoot = DoubleHash(tx);
    std::cout << "Merkle Root: " << merkleRoot.ToString() << std::endl;
    
    // Mining loop
    uint32_t nNonce = 0;
    auto start_time = std::chrono::high_resolution_clock::now();
    uint64_t attempts = 0;
    
    while (true) {
        // Create block header
        std::vector<unsigned char> header = SerializeBlockHeader(nTime, nNonce, nBits, merkleRoot);
        
        // Calculate block hash
        uint256 hash = DoubleHash(header);
        
        attempts++;
        
        // Check if hash meets target
        if (hash < target) {
            auto end_time = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
            double seconds = duration.count() / 1000.0;
            double hash_rate = attempts / seconds;
            
            std::cout << std::endl << "SUCCESS! Genesis block mined!" << std::endl;
            std::cout << "Nonce: " << nNonce << std::endl;
            std::cout << "Hash: " << hash.ToString() << std::endl;
            std::cout << "Time elapsed: " << std::fixed << std::setprecision(2) << seconds << " seconds" << std::endl;
            std::cout << "Hash rate: " << std::fixed << std::setprecision(0) << hash_rate << " H/s" << std::endl;
            std::cout << std::endl;
            std::cout << "Add these values to chainparams.cpp:" << std::endl;
            std::cout << "nNonce: " << nNonce << std::endl;
            std::cout << "Genesis Hash: " << hash.ToString() << std::endl;
            std::cout << "Merkle Root: " << merkleRoot.ToString() << std::endl;
            break;
        }
        
        // Progress reporting
        if (attempts % 100000 == 0) {
            auto current_time = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(current_time - start_time);
            double seconds = duration.count() / 1000.0;
            double hash_rate = attempts / seconds;
            
            std::cout << "\rAttempts: " << attempts << " | Nonce: " << nNonce 
                      << " | Hash Rate: " << std::fixed << std::setprecision(0) << hash_rate << " H/s" << std::flush;
        }
        
        nNonce++;
        
        // Prevent infinite loop in case of issues
        if (nNonce == 0) {
            std::cout << std::endl << "Nonce overflow! This shouldn't happen with proper difficulty." << std::endl;
            break;
        }
    }
    
    return 0;
}