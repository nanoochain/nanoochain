#!/bin/bash

# Nanoochain Development Environment Setup Script
# This script sets up a complete development environment for Nanoochain

set -e

# Configuration
NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$NANOOCHAIN_DIR/build"
DATA_DIR="$NANOOCHAIN_DIR/data"
SCRIPTS_DIR="$NANOOCHAIN_DIR/scripts"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_header() {
    echo -e "${BLUE}[SETUP]${NC} $1"
}

print_header "Nanoochain Development Environment Setup"
echo ""

# Check if we're in the right directory
if [ ! -f "$NANOOCHAIN_DIR/CMakeLists.txt" ]; then
    print_error "This doesn't appear to be the Nanoochain source directory"
    print_error "Please run this script from the Nanoochain root directory"
    exit 1
fi

# Make scripts executable
print_status "Making scripts executable..."
chmod +x "$SCRIPTS_DIR"/*.sh

# Create data directory
print_status "Creating data directory: $DATA_DIR"
mkdir -p "$DATA_DIR"

# Create logs directory
print_status "Creating logs directory: $DATA_DIR/logs"
mkdir -p "$DATA_DIR/logs"

# Check if build exists
if [ ! -d "$BUILD_DIR" ] || [ ! -f "$BUILD_DIR/bin/bitcoind" ]; then
    print_warning "Build not found or incomplete"
    print_status "Building Nanoochain..."
    
    # Create build directory if it doesn't exist
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"
    
    # Configure with CMake
    print_status "Configuring with CMake..."
    cmake .. -DCMAKE_BUILD_TYPE=Release
    
    # Build
    print_status "Building (this may take a while)..."
    make -j$(nproc)
    
    cd "$NANOOCHAIN_DIR"
    print_status "Build completed successfully"
else
    print_status "Build directory found and appears complete"
fi

# Create wallet directory
print_status "Creating wallet directory: $DATA_DIR/wallets"
mkdir -p "$DATA_DIR/wallets"

# Copy configuration file if it doesn't exist in data directory
if [ ! -f "$DATA_DIR/nanoochain.conf" ]; then
    if [ -f "$NANOOCHAIN_DIR/nanoochain.conf" ]; then
        print_status "Copying configuration file to data directory..."
        cp "$NANOOCHAIN_DIR/nanoochain.conf" "$DATA_DIR/"
    else
        print_warning "Configuration file not found, creating basic one..."
        cat > "$DATA_DIR/nanoochain.conf" << EOF
# Basic Nanoochain Configuration
regtest=1
server=1
rpcuser=nanoochain
rpcpassword=nanoochain_dev_password
rpcallowip=127.0.0.1
rpcport=18332
port=18333
wallet=dev_wallet
printtoconsole=1
EOF
    fi
fi

# Create useful aliases file
print_status "Creating aliases file..."
cat > "$NANOOCHAIN_DIR/aliases.sh" << 'EOF'
#!/bin/bash
# Nanoochain Development Aliases
# Source this file to get convenient aliases: source aliases.sh

NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Node management
alias nstart="$NANOOCHAIN_DIR/scripts/start_node.sh"
alias nstop="$NANOOCHAIN_DIR/scripts/stop_node.sh"
alias nrestart="$NANOOCHAIN_DIR/scripts/stop_node.sh && sleep 2 && $NANOOCHAIN_DIR/scripts/start_node.sh"

# CLI shortcuts
alias ncli="$NANOOCHAIN_DIR/scripts/cli.sh"
alias ninfo="$NANOOCHAIN_DIR/scripts/cli.sh getblockchaininfo"
alias nwallet="$NANOOCHAIN_DIR/scripts/cli.sh getwalletinfo"
alias nbalance="$NANOOCHAIN_DIR/scripts/cli.sh getbalance"
alias naddress="$NANOOCHAIN_DIR/scripts/cli.sh getnewaddress"

# Development shortcuts
alias ngenerate="$NANOOCHAIN_DIR/scripts/cli.sh generate"
alias ntx="$NANOOCHAIN_DIR/scripts/cli.sh listtransactions"
alias npeers="$NANOOCHAIN_DIR/scripts/cli.sh getpeerinfo"

# Build shortcuts
alias nbuild="cd $NANOOCHAIN_DIR/build && make -j\$(nproc)"
alias nrebuild="cd $NANOOCHAIN_DIR/build && make clean && make -j\$(nproc)"

echo "Nanoochain aliases loaded!"
echo "Available commands:"
echo "  nstart, nstop, nrestart  - Node management"
echo "  ncli                     - CLI wrapper"
echo "  ninfo, nwallet, nbalance - Quick info commands"
echo "  naddress, ngenerate      - Development helpers"
echo "  nbuild, nrebuild         - Build shortcuts"
EOF

chmod +x "$NANOOCHAIN_DIR/aliases.sh"

# Create a quick test script
print_status "Creating test script..."
cat > "$SCRIPTS_DIR/quick_test.sh" << 'EOF'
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
EOF

chmod +x "$SCRIPTS_DIR/quick_test.sh"

# Summary
echo ""
print_header "Setup Complete!"
echo ""
print_status "Development environment is ready. Here's what was set up:"
echo ""
echo "📁 Directories:"
echo "   - Data: $DATA_DIR"
echo "   - Build: $BUILD_DIR"
echo "   - Scripts: $SCRIPTS_DIR"
echo ""
echo "🔧 Scripts created:"
echo "   - start_node.sh    - Start the Nanoochain node"
echo "   - stop_node.sh     - Stop the Nanoochain node"
echo "   - cli.sh           - CLI wrapper for easy commands"
echo "   - quick_test.sh    - Run a quick functionality test"
echo ""
echo "⚡ Quick start:"
echo "   1. Source aliases: source aliases.sh"
echo "   2. Start node:     ./scripts/start_node.sh --daemon"
echo "   3. Test CLI:       ./scripts/cli.sh getblockchaininfo"
echo "   4. Run tests:      ./scripts/quick_test.sh"
echo ""
print_status "Happy developing with Nanoochain! 🚀"