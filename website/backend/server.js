const express = require('express')
const cors = require('cors')
const app = express()
const PORT = process.env.PORT || 3001

// Middleware
app.use(cors())
app.use(express.json())

// Mock data for demonstration
const mockData = {
  poolStats: {
    hashrate: '1.23 TH/s',
    miners: 156,
    blocks: 42,
    lastBlock: '2 minutes ago',
    difficulty: '12345678.90',
    networkHashrate: '5.67 TH/s'
  },
  networkStats: {
    blockHeight: 1000,
    difficulty: '12345678.90',
    hashrate: '1.23 TH/s',
    totalSupply: '21000000 NANO'
  },
  miners: {},
  blocks: [],
  transactions: []
}

// Pool API endpoints
app.get('/api/pool/stats', (req, res) => {
  res.json(mockData.poolStats)
})

app.post('/api/pool/connect', (req, res) => {
  const { address } = req.body
  
  if (!address || !address.startsWith('nano1')) {
    return res.status(400).json({ error: 'Invalid Nanoochain address' })
  }

  // Mock miner stats
  const minerStats = {
    address,
    hashrate: '125.5 MH/s',
    shares: 1247,
    earnings: 15.75,
    workers: 3,
    lastSeen: new Date().toISOString(),
    connected: true
  }

  mockData.miners[address] = minerStats
  res.json({ success: true, miner: minerStats })
})

app.get('/api/pool/miner/:address', (req, res) => {
  const { address } = req.params
  const miner = mockData.miners[address]
  
  if (!miner) {
    return res.status(404).json({ error: 'Miner not found' })
  }
  
  res.json(miner)
})

// Blockchain API endpoints
app.get('/api/blockchain/stats', (req, res) => {
  res.json(mockData.networkStats)
})

app.get('/api/blockchain/blocks', (req, res) => {
  const recentBlocks = [
    {
      height: 1000,
      hash: '00000000000000000007878ec04bb2543ee2c3b9b2b6e8c4b5c6d7e8f9a0b1c2',
      timestamp: Date.now() - 600000,
      transactions: 15,
      size: 1024,
      difficulty: '12345678.90'
    },
    {
      height: 999,
      hash: '00000000000000000008989fd05cc3654ff3d4c0c3c7f9d5c6d8e9f0a1b2c3d4',
      timestamp: Date.now() - 1200000,
      transactions: 8,
      size: 768,
      difficulty: '12345678.85'
    }
  ]
  res.json(recentBlocks)
})

app.get('/api/blockchain/transactions', (req, res) => {
  const recentTransactions = [
    {
      txid: 'a1b2c3d4e5f6789012345678901234567890123456789012345678901234567890',
      amount: 50.0,
      fee: 0.001,
      confirmations: 6,
      timestamp: Date.now() - 300000
    },
    {
      txid: 'b2c3d4e5f6789012345678901234567890123456789012345678901234567891',
      amount: 25.5,
      fee: 0.001,
      confirmations: 12,
      timestamp: Date.now() - 600000
    }
  ]
  res.json(recentTransactions)
})

// Wallet API endpoints
app.post('/api/wallet/balance', (req, res) => {
  const { address } = req.body
  
  if (!address || !address.startsWith('nano1')) {
    return res.status(400).json({ error: 'Invalid address' })
  }

  // Mock balance
  res.json({
    address,
    balance: 1250.75,
    pending: 0
  })
})

app.post('/api/wallet/send', (req, res) => {
  const { from, to, amount } = req.body
  
  // Mock send transaction
  res.json({
    success: false,
    error: 'Network not live yet',
    message: 'Transaction functionality will be available when the Nanoochain network is live'
  })
})

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() })
})

// Start server
app.listen(PORT, () => {
  console.log(`Nanoochain backend server running on port ${PORT}`)
  console.log(`Health check: http://localhost:${PORT}/health`)
  console.log(`Pool API: http://localhost:${PORT}/api/pool/stats`)
  console.log(`Blockchain API: http://localhost:${PORT}/api/blockchain/stats`)
})