#!/bin/bash

# Nanoochain Node Startup Script
# This script helps start the Nanoochain node with proper configuration

set -e

# Configuration
NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$NANOOCHAIN_DIR/build"
DATA_DIR="$NANOOCHAIN_DIR/data"
CONFIG_FILE="$NANOOCHAIN_DIR/nanoochain.conf"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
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

# Check if build directory exists
if [ ! -d "$BUILD_DIR" ]; then
    print_error "Build directory not found: $BUILD_DIR"
    print_error "Please build Nanoochain first using: make -j\$(nproc)"
    exit 1
fi

# Check if bitcoind exists
if [ ! -f "$BUILD_DIR/bin/bitcoind" ]; then
    print_error "bitcoind not found in: $BUILD_DIR/bin/"
    print_error "Please build Nanoochain first"
    exit 1
fi

# Create data directory if it doesn't exist
mkdir -p "$DATA_DIR"

# Copy config file to data directory if it doesn't exist there
if [ ! -f "$DATA_DIR/nanoochain.conf" ] && [ -f "$CONFIG_FILE" ]; then
    print_status "Copying configuration file to data directory..."
    cp "$CONFIG_FILE" "$DATA_DIR/"
fi

# Parse command line arguments
NETWORK="regtest"
DAEMON_MODE=false
HELP=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --mainnet)
            NETWORK="mainnet"
            shift
            ;;
        --testnet)
            NETWORK="testnet"
            shift
            ;;
        --regtest)
            NETWORK="regtest"
            shift
            ;;
        --daemon|-d)
            DAEMON_MODE=true
            shift
            ;;
        --help|-h)
            HELP=true
            shift
            ;;
        *)
            print_error "Unknown option: $1"
            HELP=true
            shift
            ;;
    esac
done

# Show help
if [ "$HELP" = true ]; then
    echo "Nanoochain Node Startup Script"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --mainnet     Start in mainnet mode"
    echo "  --testnet     Start in testnet mode"
    echo "  --regtest     Start in regtest mode (default)"
    echo "  --daemon, -d  Run as daemon"
    echo "  --help, -h    Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0                    # Start in regtest mode (interactive)"
    echo "  $0 --daemon           # Start in regtest mode (daemon)"
    echo "  $0 --testnet --daemon # Start in testnet mode (daemon)"
    exit 0
fi

# Build command
CMD="$BUILD_DIR/bin/bitcoind"
CMD_ARGS="-datadir=$DATA_DIR"

# Add network parameter
if [ "$NETWORK" = "testnet" ]; then
    CMD_ARGS="$CMD_ARGS -testnet"
elif [ "$NETWORK" = "regtest" ]; then
    CMD_ARGS="$CMD_ARGS -regtest"
fi

# Add daemon mode if requested
if [ "$DAEMON_MODE" = true ]; then
    CMD_ARGS="$CMD_ARGS -daemon"
fi

# Print startup information
print_status "Starting Nanoochain node..."
print_status "Network: $NETWORK"
print_status "Data directory: $DATA_DIR"
print_status "Daemon mode: $DAEMON_MODE"

# Check if node is already running
if pgrep -f "bitcoind.*$DATA_DIR" > /dev/null; then
    print_warning "Nanoochain node appears to be already running"
    print_warning "Use scripts/stop_node.sh to stop it first"
    exit 1
fi

# Start the node
print_status "Executing: $CMD $CMD_ARGS"
exec $CMD $CMD_ARGS