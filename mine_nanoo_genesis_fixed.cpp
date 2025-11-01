#include <iostream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <vector>
#include <openssl/sha.h>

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

uint256 Hash(const std::vector<unsigned char>& data) {
    uint256 result;
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data.data(), data.size());
    SHA256_Final(result.data, &ctx);
    return result;
}

uint256 DoubleHash(const std::vector<unsigned char>& data) {
    uint256 first = Hash(data);
    std::vector<unsigned char> firstVec(first.data, first.data + 32);
    return Hash(firstVec);
}

uint256 BitsToTarget(uint32_t nBits) {
    uint256 target;
    
    int nShift = (nBits >> 24) & 0xff;
    uint32_t nBase = 0x0000ffff;
    
    if (nShift <= 3) {
        nBase >>= 8 * (3 - nShift);
        target.data[0] = nBase & 0xff;
        target.data[1] = (nBase >> 8) & 0xff;
        target.data[2] = (nBase >> 16) & 0xff;
    } else {
        nBase <<= 8 * (nShift - 3);
        int offset = 32 - nShift;
        if (offset >= 0 && offset < 29) {
            target.data[offset] = nBase & 0xff;
            target.data[offset + 1] = (nBase >> 8) & 0xff;
            target.data[offset + 2] = (nBase >> 16) & 0xff;
        }
    }
    
    return target;
}

// Serialize a CScriptNum (Bitcoin Core style)
std::vector<unsigned char> SerializeCScriptNum(int64_t value) {
    std::vector<unsigned char> result;
    
    if (value == 0) {
        return result; // Empty for zero
    }
    
    bool neg = value < 0;
    uint64_t absvalue = neg ? -value : value;
    
    while (absvalue) {
        result.push_back(absvalue & 0xff);
        absvalue >>= 8;
    }
    
    if (result.back() & 0x80) {
        result.push_back(neg ? 0x80 : 0);
    } else if (neg) {
        result.back() |= 0x80;
    }
    
    return result;
}

// Create scriptSig exactly like Bitcoin Core
std::vector<unsigned char> CreateScriptSig() {
    std::vector<unsigned char> script;
    
    // Push 486604799 (0x1d00ffff)
    uint32_t value1 = 486604799;
    script.push_back(0x04); // OP_PUSHDATA 4 bytes
    script.push_back(value1 & 0xff);
    script.push_back((value1 >> 8) & 0xff);
    script.push_back((value1 >> 16) & 0xff);
    script.push_back((value1 >> 24) & 0xff);
    
    // Push CScriptNum(4)
    std::vector<unsigned char> scriptNum4 = SerializeCScriptNum(4);
    script.push_back(scriptNum4.size());
    script.insert(script.end(), scriptNum4.begin(), scriptNum4.end());
    
    // Push timestamp
    const char* timestamp = "01/Jan/2025 Nanoochain Genesis - The Future of Nano Transactions";
    size_t timestamp_len = strlen(timestamp);
    script.push_back(timestamp_len);
    for (size_t i = 0; i < timestamp_len; i++) {
        script.push_back(timestamp[i]);
    }
    
    return script;
}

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
    
    // Input: Script
    std::vector<unsigned char> script = CreateScriptSig();
    tx.push_back(script.size());
    tx.insert(tx.end(), script.begin(), script.end());
    
    // Input: Sequence (4 bytes, all 0xFF)
    tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF); tx.push_back(0xFF);
    
    // Output count (1 byte)
    tx.push_back(0x01);
    
    // Output: Value (8 bytes, little endian) - 25 NANOO = 2500000000 satoshis
    uint64_t value = 2500000000ULL;
    tx.push_back(value & 0xff);
    tx.push_back((value >> 8) & 0xff);
    tx.push_back((value >> 16) & 0xff);
    tx.push_back((value >> 24) & 0xff);
    tx.push_back((value >> 32) & 0xff);
    tx.push_back((value >> 40) & 0xff);
    tx.push_back((value >> 48) & 0xff);
    tx.push_back((value >> 56) & 0xff);
    
    // Output: Script (P2PK with Nanoochain public key)
    std::vector<unsigned char> pubkey_hex;
    const char* pubkey_str = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";
    
    for (size_t i = 0; i < strlen(pubkey_str); i += 2) {
        char hex_byte[3] = {pubkey_str[i], pubkey_str[i+1], 0};
        pubkey_hex.push_back(strtol(hex_byte, nullptr, 16));
    }
    
    // Script: PUSH(pubkey) OP_CHECKSIG
    tx.push_back(pubkey_hex.size() + 2); // Script length
    tx.push_back(pubkey_hex.size()); // Push pubkey
    tx.insert(tx.end(), pubkey_hex.begin(), pubkey_hex.end());
    tx.push_back(0xac); // OP_CHECKSIG
    
    // Lock time (4 bytes)
    tx.push_back(0x00); tx.push_back(0x00); tx.push_back(0x00); tx.push_back(0x00);
    
    return tx;
}

std::vector<unsigned char> SerializeBlockHeader(uint32_t nTime, uint32_t nNonce, uint32_t nBits, const uint256& merkleRoot) {
    std::vector<unsigned char> header;
    
    // Version (4 bytes, little endian)
    uint32_t version = 1;
    header.push_back(version & 0xff);
    header.push_back((version >> 8) & 0xff);
    header.push_back((version >> 16) & 0xff);
    header.push_back((version >> 24) & 0xff);
    
    // Previous block hash (32 bytes of zeros)
    for (int i = 0; i < 32; i++) header.push_back(0x00);
    
    // Merkle root (32 bytes, little endian)
    for (int i = 0; i < 32; i++) header.push_back(merkleRoot.data[i]);
    
    // Timestamp (4 bytes, little endian)
    header.push_back(nTime & 0xff);
    header.push_back((nTime >> 8) & 0xff);
    header.push_back((nTime >> 16) & 0xff);
    header.push_back((nTime >> 24) & 0xff);
    
    // Bits (4 bytes, little endian)
    header.push_back(nBits & 0xff);
    header.push_back((nBits >> 8) & 0xff);
    header.push_back((nBits >> 16) & 0xff);
    header.push_back((nBits >> 24) & 0xff);
    
    // Nonce (4 bytes, little endian)
    header.push_back(nNonce & 0xff);
    header.push_back((nNonce >> 8) & 0xff);
    header.push_back((nNonce >> 16) & 0xff);
    header.push_back((nNonce >> 24) & 0xff);
    
    return header;
}

int main() {
    std::cout << "Mining Nanoochain Genesis Block (Fixed Version)" << std::endl;
    std::cout << "===============================================" << std::endl;
    
    uint32_t nTime = 1735689600; // January 1, 2025
    uint32_t nBits = 0x1d00ffff; // Difficulty
    
    // Create genesis transaction
    std::vector<unsigned char> genesisTx = SerializeGenesisTransaction();
    
    // Calculate Merkle root (for single transaction, it's just the transaction hash)
    uint256 merkleRoot = DoubleHash(genesisTx);
    
    std::cout << "Genesis Transaction Hash (Merkle Root): " << merkleRoot.ToString() << std::endl;
    
    // Calculate target
    uint256 target = BitsToTarget(nBits);
    std::cout << "Target: " << target.ToString() << std::endl;
    
    // Mine the block
    uint32_t nNonce = 0;
    auto start_time = std::chrono::high_resolution_clock::now();
    
    while (true) {
        std::vector<unsigned char> header = SerializeBlockHeader(nTime, nNonce, nBits, merkleRoot);
        uint256 hash = DoubleHash(header);
        
        if (hash < target) {
            auto end_time = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::seconds>(end_time - start_time);
            
            std::cout << std::endl << "SUCCESS!" << std::endl;
            std::cout << "Nonce: " << nNonce << std::endl;
            std::cout << "Genesis Hash: " << hash.ToString() << std::endl;
            std::cout << "Merkle Root: " << merkleRoot.ToString() << std::endl;
            std::cout << "Time taken: " << duration.count() << " seconds" << std::endl;
            break;
        }
        
        nNonce++;
        if (nNonce % 100000 == 0) {
            std::cout << "Tried " << nNonce << " nonces..." << std::endl;
        }
    }
    
    return 0;
}