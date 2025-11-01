#!/bin/bash

# Nanoochain Wallet Setup Script
# This script creates and manages wallets for Nanoochain

set -e

# Configuration
NANOOCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$NANOOCHAIN_DIR/build"
DATA_DIR="$NANOOCHAIN_DIR/data"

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
    echo -e "${BLUE}[WALLET]${NC} $1"
}

# Parse command line arguments
NETWORK="regtest"
WALLET_NAME="nanoochain_wallet"
CREATE_WALLET=false
LOAD_WALLET=false
LIST_WALLETS=false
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
        --create|-c)
            CREATE_WALLET=true
            shift
            ;;
        --load|-l)
            LOAD_WALLET=true
            shift
            ;;
        --list)
            LIST_WALLETS=true
            shift
            ;;
        --name|-n)
            WALLET_NAME="$2"
            shift 2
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
    echo "Nanoochain Wallet Setup Script"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --mainnet           Use mainnet"
    echo "  --testnet           Use testnet"
    echo "  --regtest           Use regtest (default)"
    echo "  --create, -c        Create a new wallet"
    echo "  --load, -l          Load an existing wallet"
    echo "  --list              List available wallets"
    echo "  --name, -n NAME     Wallet name (default: nanoochain_wallet)"
    echo "  --help, -h          Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0 --create                    # Create default wallet"
    echo "  $0 --create --name mywallet    # Create named wallet"
    echo "  $0 --load --name mywallet      # Load specific wallet"
    echo "  $0 --list                      # List all wallets"
    exit 0
fi

# Build CLI command
CLI_CMD="$BUILD_DIR/bin/bitcoin-cli"
CLI_ARGS="-datadir=$DATA_DIR"

# Add network parameter
if [ "$NETWORK" = "testnet" ]; then
    CLI_ARGS="$CLI_ARGS -testnet"
elif [ "$NETWORK" = "regtest" ]; then
    CLI_ARGS="$CLI_ARGS -regtest"
fi

# Check if node is running
if ! $CLI_CMD $CLI_ARGS getblockchaininfo >/dev/null 2>&1; then
    print_error "Nanoochain node is not running or not responding"
    print_error "Please start the node first using: ./scripts/start_node.sh --daemon"
    exit 1
fi

print_header "Nanoochain Wallet Management ($NETWORK)"

# List wallets
if [ "$LIST_WALLETS" = true ]; then
    print_status "Available wallets:"
    $CLI_CMD $CLI_ARGS listwallets || print_warning "No wallets loaded"
    
    print_status "Wallet directories:"
    if [ -d "$DATA_DIR/wallets" ]; then
        ls -la "$DATA_DIR/wallets/" 2>/dev/null || print_warning "No wallet directories found"
    else
        print_warning "Wallets directory does not exist"
    fi
    exit 0
fi

# Create wallet
if [ "$CREATE_WALLET" = true ]; then
    print_status "Creating wallet: $WALLET_NAME"
    
    # Check if wallet already exists
    if $CLI_CMD $CLI_ARGS listwallets | grep -q "\"$WALLET_NAME\""; then
        print_warning "Wallet '$WALLET_NAME' is already loaded"
    else
        # Try to create the wallet (with descriptors enabled)
        if $CLI_CMD $CLI_ARGS createwallet "$WALLET_NAME" false false "" false true true; then
            print_status "Wallet '$WALLET_NAME' created successfully"
            
            # Generate some addresses
            print_status "Generating initial addresses..."
            for i in {1..5}; do
                ADDRESS=$($CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getnewaddress "address_$i")
                echo "  Address $i: $ADDRESS"
            done
            
            # Show wallet info
            print_status "Wallet information:"
            $CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getwalletinfo
            
        else
            print_error "Failed to create wallet '$WALLET_NAME'"
            exit 1
        fi
    fi
fi

# Load wallet
if [ "$LOAD_WALLET" = true ]; then
    print_status "Loading wallet: $WALLET_NAME"
    
    if $CLI_CMD $CLI_ARGS loadwallet "$WALLET_NAME"; then
        print_status "Wallet '$WALLET_NAME' loaded successfully"
        
        # Show wallet info
        print_status "Wallet information:"
        $CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getwalletinfo
    else
        print_error "Failed to load wallet '$WALLET_NAME'"
        print_error "Make sure the wallet exists or create it first with --create"
        exit 1
    fi
fi

# If no specific action, show current status
if [ "$CREATE_WALLET" = false ] && [ "$LOAD_WALLET" = false ] && [ "$LIST_WALLETS" = false ]; then
    print_status "Current wallet status:"
    
    # List loaded wallets
    LOADED_WALLETS=$($CLI_CMD $CLI_ARGS listwallets)
    if [ "$LOADED_WALLETS" = "[]" ]; then
        print_warning "No wallets are currently loaded"
        print_status "To create a wallet, run: $0 --create"
        print_status "To load a wallet, run: $0 --load --name WALLET_NAME"
    else
        print_status "Loaded wallets:"
        echo "$LOADED_WALLETS"
        
        # If there's a default wallet, show its info
        if echo "$LOADED_WALLETS" | grep -q "\"$WALLET_NAME\""; then
            print_status "Default wallet ($WALLET_NAME) information:"
            $CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getwalletinfo
        fi
    fi
fi