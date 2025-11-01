# Nanoochain.com - Nanoochain Web Interface

The official web interface for the Nanoochain cryptocurrency network.

## Features

- **Block Explorer**: Browse blocks, transactions, and network statistics
- **Web Wallet**: Send and receive NANO coins (when network is live)
- **Mining Pool**: Connect miners and track pool statistics
- **Real-time Data**: Live network statistics and blockchain data

## Development

### Prerequisites
- Node.js 12+ 
- npm

### Installation
```bash
npm install --legacy-peer-deps
```

### Development Server
```bash
npm run dev
```

### Backend Server
```bash
npm run backend
```

### Build for Production
```bash
npm run build
```

## API Endpoints

### Blockchain API
- `GET /api/blockchain?type=stats` - Network statistics
- `GET /api/blockchain?type=blocks` - Recent blocks
- `GET /api/blockchain?type=transactions` - Recent transactions

### Pool API
- `GET /api/pool/stats` - Pool statistics
- `POST /api/pool/connect` - Connect miner
- `GET /api/pool/miner/:address` - Miner statistics

### Wallet API
- `POST /api/wallet/balance` - Get wallet balance
- `POST /api/wallet/send` - Send transaction (when network is live)

## Network Status

⚠️ **The Nanoochain network is currently in development**

The genesis block is being mined and the network is not yet live. All transaction functionality is currently disabled and showing mock data.

## Technology Stack

- **Frontend**: Next.js 12, React 17, TypeScript, Tailwind CSS
- **Backend**: Express.js, Node.js
- **Icons**: Lucide React
- **Styling**: Tailwind CSS with custom Nanoo theme

## License

MIT License - see LICENSE file for details.