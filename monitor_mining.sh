#!/bin/bash

# Nanoochain Genesis Mining Monitor
# This script monitors the progress of the genesis block mining process

echo "=== Nanoochain Genesis Mining Monitor ==="
echo "Monitoring mining progress..."
echo

# Function to get current nonce count from mining process
get_nonce_count() {
    # Look for the mining process and get the latest nonce count
    if pgrep -f "mine_nanoo_genesis_fixed" > /dev/null; then
        # Get the last few lines of output and extract nonce count
        local last_line=$(ps aux | grep "mine_nanoo_genesis_fixed" | grep -v grep | head -1)
        if [ ! -z "$last_line" ]; then
            echo "Mining process is running (PID: $(pgrep -f mine_nanoo_genesis_fixed))"
            return 0
        fi
    fi
    echo "Mining process not found"
    return 1
}

# Function to estimate completion time
estimate_completion() {
    local current_nonces=$1
    local start_time=$2
    local current_time=$(date +%s)
    local elapsed=$((current_time - start_time))
    
    if [ $elapsed -gt 0 ]; then
        local rate=$((current_nonces / elapsed))
        echo "Mining rate: ~$rate nonces/second"
        
        # Estimate based on difficulty (this is approximate)
        # For Bitcoin-like difficulty, we might need 2^32 attempts on average
        local target_nonces=4294967296  # 2^32
        local remaining=$((target_nonces - current_nonces))
        
        if [ $rate -gt 0 ]; then
            local eta_seconds=$((remaining / rate))
            local eta_hours=$((eta_seconds / 3600))
            local eta_minutes=$(((eta_seconds % 3600) / 60))
            echo "Estimated time remaining: ${eta_hours}h ${eta_minutes}m"
        fi
    fi
}

# Main monitoring loop
if get_nonce_count; then
    echo "Use Ctrl+C to stop monitoring"
    echo
    
    start_time=$(date +%s)
    
    while true; do
        clear
        echo "=== Nanoochain Genesis Mining Monitor ==="
        echo "Time: $(date)"
        echo
        
        if get_nonce_count; then
            echo "Status: Mining in progress"
            echo
            echo "To check detailed progress, run:"
            echo "  tail -f /proc/\$(pgrep -f mine_nanoo_genesis_fixed)/fd/1 2>/dev/null || echo 'No output available'"
            echo
            echo "Press Ctrl+C to stop monitoring"
        else
            echo "Mining process has stopped!"
            echo "Check for results or restart the mining script."
            break
        fi
        
        sleep 30
    done
else
    echo "Mining process is not currently running."
    echo
    echo "To start mining, run:"
    echo "  ./mine_nanoo_genesis_fixed"
    echo
    echo "To check if mining completed, look for output files:"
    echo "  ls -la *.log *.out genesis_* 2>/dev/null || echo 'No output files found'"
fi