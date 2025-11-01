#!/bin/bash

# Nanoochain CLI Wrapper Script
# This script provides easy access to bitcoin-cli with proper configuration

set -e

# Configuration
NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$NANOOCHAIN_DIR/build"
DATA_DIR="$NANOOCHAIN_DIR/data"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

# Check if bitcoin-cli exists
if [ ! -f "$BUILD_DIR/bin/bitcoin-cli" ]; then
    print_error "bitcoin-cli not found in: $BUILD_DIR/bin/"
    print_error "Please build Nanoochain first"
    exit 1
fi

# Parse network from arguments or use default
NETWORK="regtest"
CLI_ARGS=()
HELP=false

# Process arguments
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
        --help|-h)
            HELP=true
            break
            ;;
        *)
            CLI_ARGS+=("$1")
            shift
            ;;
    esac
done

# Show help
if [ "$HELP" = true ] || [ ${#CLI_ARGS[@]} -eq 0 ]; then
    echo "Nanoochain CLI Wrapper Script"
    echo ""
    echo "Usage: $0 [NETWORK_OPTIONS] <bitcoin-cli-command> [args...]"
    echo ""
    echo "Network Options:"
    echo "  --mainnet     Connect to mainnet node"
    echo "  --testnet     Connect to testnet node"
    echo "  --regtest     Connect to regtest node (default)"
    echo ""
    echo "Examples:"
    echo "  $0 getblockchaininfo              # Get blockchain info (regtest)"
    echo "  $0 --testnet getblockchaininfo    # Get blockchain info (testnet)"
    echo "  $0 getnewaddress                  # Generate new address"
    echo "  $0 getbalance                     # Get wallet balance"
    echo "  $0 help                           # Show all available commands"
    echo ""
    echo "Common Commands:"
    echo "  getblockchaininfo    - Get blockchain information"
    echo "  getwalletinfo        - Get wallet information"
    echo "  getnewaddress        - Generate a new address"
    echo "  getbalance           - Get wallet balance"
    echo "  sendtoaddress        - Send coins to an address"
    echo "  listtransactions     - List recent transactions"
    echo "  generate <blocks>    - Generate blocks (regtest only)"
    echo "  stop                 - Stop the node"
    echo ""
    
    if [ ${#CLI_ARGS[@]} -eq 0 ]; then
        exit 0
    fi
fi

# Build command
CMD="$BUILD_DIR/bin/bitcoin-cli"
CMD_ARGS="-datadir=$DATA_DIR"

# Add network parameter
if [ "$NETWORK" = "testnet" ]; then
    CMD_ARGS="$CMD_ARGS -testnet"
elif [ "$NETWORK" = "regtest" ]; then
    CMD_ARGS="$CMD_ARGS -regtest"
fi

# Execute the command
exec $CMD $CMD_ARGS "${CLI_ARGS[@]}"