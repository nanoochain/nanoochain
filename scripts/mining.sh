#!/bin/bash

# Nanoochain Mining Script
# This script handles mining operations for development and testing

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
    echo -e "${BLUE}[MINING]${NC} $1"
}

# Parse command line arguments
NETWORK="regtest"
BLOCKS=1
WALLET_NAME="nanoochain_wallet"
ADDRESS=""
CONTINUOUS=false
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
        --blocks|-b)
            BLOCKS="$2"
            shift 2
            ;;
        --wallet|-w)
            WALLET_NAME="$2"
            shift 2
            ;;
        --address|-a)
            ADDRESS="$2"
            shift 2
            ;;
        --continuous|-c)
            CONTINUOUS=true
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
    echo "Nanoochain Mining Script"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --mainnet               Use mainnet (mining not recommended)"
    echo "  --testnet               Use testnet"
    echo "  --regtest               Use regtest (default, recommended for development)"
    echo "  --blocks, -b NUM        Number of blocks to mine (default: 1)"
    echo "  --wallet, -w NAME       Wallet to receive mining rewards (default: nanoochain_wallet)"
    echo "  --address, -a ADDR      Specific address to receive rewards"
    echo "  --continuous, -c        Mine continuously (Ctrl+C to stop)"
    echo "  --help, -h              Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0                      # Mine 1 block to default wallet"
    echo "  $0 --blocks 10          # Mine 10 blocks"
    echo "  $0 --continuous         # Mine continuously"
    echo "  $0 --address bc1q...    # Mine to specific address"
    echo ""
    echo "Note: Mining is only practical in regtest mode for development."
    echo "      In mainnet/testnet, use actual mining software."
    exit 0
fi

# Validate network for mining
if [ "$NETWORK" != "regtest" ]; then
    print_warning "Mining is only recommended in regtest mode for development"
    print_warning "In $NETWORK mode, you should use dedicated mining software"
    read -p "Are you sure you want to continue? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        print_status "Mining cancelled"
        exit 0
    fi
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

print_header "Nanoochain Mining ($NETWORK)"

# Get mining address
if [ -z "$ADDRESS" ]; then
    # Check if wallet is loaded
    if ! $CLI_CMD $CLI_ARGS listwallets | grep -q "\"$WALLET_NAME\""; then
        print_warning "Wallet '$WALLET_NAME' is not loaded"
        print_status "Attempting to load wallet..."
        
        if ! $CLI_CMD $CLI_ARGS loadwallet "$WALLET_NAME" 2>/dev/null; then
            print_warning "Could not load wallet '$WALLET_NAME'"
            print_status "Creating new wallet..."
            
            if ! $CLI_CMD $CLI_ARGS createwallet "$WALLET_NAME" false false "" false true true; then
                print_error "Failed to create wallet"
                exit 1
            fi
        fi
    fi
    
    # Get a new address from the wallet
    ADDRESS=$($CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getnewaddress "mining_reward")
    print_status "Mining to address: $ADDRESS"
else
    print_status "Mining to specified address: $ADDRESS"
fi

# Show current blockchain info
print_status "Current blockchain status:"
BLOCKCHAIN_INFO=$($CLI_CMD $CLI_ARGS getblockchaininfo)
CURRENT_BLOCKS=$(echo "$BLOCKCHAIN_INFO" | grep '"blocks"' | cut -d':' -f2 | tr -d ' ,')
echo "  Current blocks: $CURRENT_BLOCKS"

# Mining function
mine_blocks() {
    local num_blocks=$1
    local target_address=$2
    
    print_status "Mining $num_blocks block(s)..."
    
    if [ "$NETWORK" = "regtest" ]; then
        # In regtest, we can use generatetoaddress
        RESULT=$($CLI_CMD $CLI_ARGS generatetoaddress "$num_blocks" "$target_address")
        
        if [ $? -eq 0 ]; then
            print_status "Successfully mined $num_blocks block(s)"
            echo "Block hashes:"
            echo "$RESULT" | sed 's/^/  /'
            
            # Show updated blockchain info
            NEW_BLOCKCHAIN_INFO=$($CLI_CMD $CLI_ARGS getblockchaininfo)
            NEW_BLOCKS=$(echo "$NEW_BLOCKCHAIN_INFO" | grep '"blocks"' | cut -d':' -f2 | tr -d ' ,')
            print_status "New block height: $NEW_BLOCKS"
            
            # Show wallet balance if using wallet
            if [ -n "$WALLET_NAME" ] && [ -z "$ADDRESS" ]; then
                BALANCE=$($CLI_CMD $CLI_ARGS -rpcwallet="$WALLET_NAME" getbalance)
                print_status "Wallet balance: $BALANCE NANO"
            fi
        else
            print_error "Mining failed"
            return 1
        fi
    else
        print_error "Block generation is only supported in regtest mode"
        print_error "In $NETWORK mode, mining requires external mining software"
        return 1
    fi
}

# Continuous mining
if [ "$CONTINUOUS" = true ]; then
    print_status "Starting continuous mining (Ctrl+C to stop)..."
    print_status "Mining 1 block every 10 seconds..."
    
    trap 'print_status "Mining stopped by user"; exit 0' INT
    
    while true; do
        mine_blocks 1 "$ADDRESS"
        sleep 10
    done
else
    # Mine specified number of blocks
    mine_blocks "$BLOCKS" "$ADDRESS"
fi

print_status "Mining completed successfully!"