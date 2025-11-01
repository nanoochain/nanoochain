# Nanoochain Configuration Files

This directory contains several configuration files for different Nanoochain network modes:

## Configuration Files

### `nanoochain-mainnet.conf`
- **Purpose**: Production mainnet configuration
- **Network**: Mainnet (port 9333)
- **RPC Port**: 9332
- **Use Case**: Running a production Nanoochain node
- **Security**: High security settings, daemon mode enabled

### `nanoochain-testnet.conf`
- **Purpose**: Testnet configuration for testing
- **Network**: Testnet (port 18333)
- **RPC Port**: 18332
- **Use Case**: Testing applications and features
- **Features**: Enhanced logging, mining options available

### `nanoochain-regtest.conf`
- **Purpose**: Development and regression testing
- **Network**: Regtest (port 18444)
- **RPC Port**: 18443
- **Use Case**: Local development and automated testing
- **Features**: Instant mining, minimal connections, verbose logging

### `nanoochain.conf` (Legacy)
- **Purpose**: Original configuration file
- **Status**: Kept for backward compatibility
- **Recommendation**: Use specific network configs above

## Usage

### Starting with a specific configuration:

```bash
# Mainnet
./bitcoind -conf=nanoochain-mainnet.conf

# Testnet
./bitcoind -conf=nanoochain-testnet.conf

# Regtest (Development)
./bitcoind -conf=nanoochain-regtest.conf
```

### Configuration Locations

The configuration file can be placed in:
- Current directory
- Nanoochain data directory (`~/.nanoochain/`)
- System configuration directory

## Important Security Notes

1. **Change default passwords** in production environments
2. **Restrict RPC access** to trusted IPs only
3. **Use strong passwords** for RPC authentication
4. **Enable firewall rules** for network ports
5. **Regular backups** of wallet files

## Network Ports

| Network | P2P Port | RPC Port | Description |
|---------|----------|----------|-------------|
| Mainnet | 9333     | 9332     | Production network |
| Testnet | 18333    | 18332    | Testing network |
| Regtest | 18444    | 18443    | Development network |

## Common Settings

### Performance Tuning
- `dbcache`: Database cache size (MB)
- `maxconnections`: Maximum peer connections
- `maxmempool`: Maximum mempool size (MB)

### Mining
- `gen=1`: Enable mining
- `genproclimit=N`: Use N CPU cores for mining

### Logging
- `debug=1`: Enable debug logging
- `logtimestamps=1`: Add timestamps to logs
- `printtoconsole=1`: Print logs to console

## Troubleshooting

### Common Issues
1. **Port conflicts**: Ensure ports are not in use by other applications
2. **Permission errors**: Check file permissions and data directory access
3. **Network connectivity**: Verify firewall settings and network configuration
4. **RPC authentication**: Ensure correct username/password in configuration

### Log Locations
- Linux: `~/.nanoochain/debug.log`
- Windows: `%APPDATA%\Nanoochain\debug.log`
- macOS: `~/Library/Application Support/Nanoochain/debug.log`

For more information, see the official Nanoochain documentation.