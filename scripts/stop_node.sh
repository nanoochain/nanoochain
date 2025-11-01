#!/bin/bash

# Nanoochain Node Stop Script
# This script helps stop the Nanoochain node gracefully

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
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Parse command line arguments
NETWORK="regtest"
FORCE=false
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
        --force|-f)
            FORCE=true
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
    echo "Nanoochain Node Stop Script"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --mainnet     Stop mainnet node"
    echo "  --testnet     Stop testnet node"
    echo "  --regtest     Stop regtest node (default)"
    echo "  --force, -f   Force kill if graceful shutdown fails"
    echo "  --help, -h    Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0            # Stop regtest node gracefully"
    echo "  $0 --testnet  # Stop testnet node gracefully"
    echo "  $0 --force    # Force stop if needed"
    exit 0
fi

# Check if bitcoin-cli exists
if [ ! -f "$BUILD_DIR/bin/bitcoin-cli" ]; then
    print_error "bitcoin-cli not found in: $BUILD_DIR/bin/"
    print_error "Cannot send graceful shutdown command"
    FORCE=true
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

print_status "Stopping Nanoochain node ($NETWORK)..."

# Try graceful shutdown first
if [ "$FORCE" = false ]; then
    print_status "Attempting graceful shutdown..."
    
    if $CLI_CMD $CLI_ARGS stop 2>/dev/null; then
        print_status "Graceful shutdown command sent"
        
        # Wait for process to stop
        for i in {1..30}; do
            if ! pgrep -f "bitcoind.*$DATA_DIR" > /dev/null; then
                print_status "Node stopped successfully"
                exit 0
            fi
            sleep 1
        done
        
        print_warning "Node did not stop within 30 seconds, trying force kill..."
        FORCE=true
    else
        print_warning "Could not send graceful shutdown command, trying force kill..."
        FORCE=true
    fi
fi

# Force kill if graceful shutdown failed
if [ "$FORCE" = true ]; then
    print_status "Force stopping Nanoochain node..."
    
    PIDS=$(pgrep -f "bitcoind.*$DATA_DIR" || true)
    
    if [ -z "$PIDS" ]; then
        print_status "No Nanoochain node process found"
        exit 0
    fi
    
    for PID in $PIDS; do
        print_status "Killing process $PID..."
        kill -TERM $PID 2>/dev/null || true
        
        # Wait a bit for TERM signal
        sleep 2
        
        # If still running, use KILL signal
        if kill -0 $PID 2>/dev/null; then
            print_warning "Process $PID still running, using KILL signal..."
            kill -KILL $PID 2>/dev/null || true
        fi
    done
    
    print_status "Force stop completed"
fi