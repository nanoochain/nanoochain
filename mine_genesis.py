#!/usr/bin/env python3
"""
Genesis Block Mining Script for Nanoochain
This script mines the genesis block by finding the correct nonce value.
"""

import hashlib
import struct
import time

def double_sha256(data):
    """Perform double SHA256 hash"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def reverse_bytes(hex_str):
    """Reverse byte order for little-endian format"""
    return bytes.fromhex(hex_str)[::-1].hex()

def mine_genesis_block():
    """Mine the genesis block for Nanoochain"""
    
    # Genesis block parameters for Nanoochain
    version = 1
    prev_hash = "00" * 32  # Genesis has no previous block
    timestamp = 1735689600  # 01/Jan/2025 Nanoochain Genesis
    bits = 0x1d00ffff  # Same difficulty as Bitcoin genesis
    
    # Merkle root for the genesis transaction
    # This is calculated from the coinbase transaction
    merkle_root = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    
    print("Mining Nanoochain Genesis Block...")
    print(f"Timestamp: {timestamp}")
    print(f"Target: {bits:08x}")
    print(f"Merkle Root: {merkle_root}")
    print()
    
    # Target for difficulty 0x1d00ffff
    target = 0x00000000ffff0000000000000000000000000000000000000000000000000000
    
    nonce = 0
    start_time = time.time()
    
    while True:
        # Construct block header (80 bytes)
        header = struct.pack('<I', version)  # Version (4 bytes)
        header += bytes.fromhex(prev_hash)   # Previous hash (32 bytes)
        header += bytes.fromhex(merkle_root) # Merkle root (32 bytes)
        header += struct.pack('<I', timestamp) # Timestamp (4 bytes)
        header += struct.pack('<I', bits)    # Bits (4 bytes)
        header += struct.pack('<I', nonce)   # Nonce (4 bytes)
        
        # Calculate hash
        hash_result = double_sha256(header)
        hash_int = int.from_bytes(hash_result, 'big')
        
        # Check if hash meets target
        if hash_int < target:
            hash_hex = hash_result[::-1].hex()  # Reverse for display
            elapsed = time.time() - start_time
            
            print(f"SUCCESS! Genesis block mined!")
            print(f"Nonce: {nonce}")
            print(f"Hash: {hash_hex}")
            print(f"Time elapsed: {elapsed:.2f} seconds")
            print(f"Hash rate: {nonce/elapsed:.0f} H/s")
            print()
            print("Add these values to chainparams.cpp:")
            print(f"nNonce: {nonce}")
            print(f"Genesis Hash: {hash_hex}")
            print(f"Merkle Root: {merkle_root}")
            break
        
        nonce += 1
        
        # Progress update every 100,000 attempts
        if nonce % 100000 == 0:
            elapsed = time.time() - start_time
            if elapsed > 0:
                print(f"Nonce: {nonce:,} | Hash rate: {nonce/elapsed:.0f} H/s")

if __name__ == "__main__":
    mine_genesis_block()