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
