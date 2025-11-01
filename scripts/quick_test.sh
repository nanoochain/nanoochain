#!/bin/bash

# Quick test script for Nanoochain development

set -e

NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

echo "Running Nanoochain Quick Test..."
echo ""

# Test 1: Check if node can start
echo "Test 1: Starting node..."
if "$NANOOCHAIN_DIR/scripts/start_node.sh" --daemon; then
    print_success "Node started successfully"
    sleep 3
    
    # Test 2: Check if CLI works
    echo "Test 2: Testing CLI connection..."
    if "$NANOOCHAIN_DIR/scripts/cli.sh" getblockchaininfo > /dev/null; then
        print_success "CLI connection works"
        
        # Test 3: Generate some blocks
        echo "Test 3: Generating test blocks..."
        if "$NANOOCHAIN_DIR/scripts/cli.sh" generate 10 > /dev/null; then
            print_success "Block generation works"
        else
            print_error "Block generation failed"
        fi
        
        # Test 4: Check wallet
        echo "Test 4: Testing wallet..."
        if "$NANOOCHAIN_DIR/scripts/cli.sh" getwalletinfo > /dev/null; then
            print_success "Wallet is accessible"
        else
            print_error "Wallet test failed"
        fi
        
    else
        print_error "CLI connection failed"
    fi
    
    # Stop the node
    echo "Stopping test node..."
    "$NANOOCHAIN_DIR/scripts/stop_node.sh"
    print_success "Test completed"
    
else
    print_error "Failed to start node"
    exit 1
fi

echo ""
echo "Quick test completed successfully!"
