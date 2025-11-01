import type { NextApiRequest, NextApiResponse } from 'next'

interface PoolStats {
  hashrate: string
  miners: number
  blocks: number
  lastBlock: number
  difficulty: string
  networkHashrate: string
  poolFee: number
  minPayout: number
}

interface Miner {
  address: string
  hashrate: string
  shares: number
  lastSeen: number
  earnings: number
}

interface Block {
  height: number
  hash: string
  timestamp: number
  reward: number
  difficulty: string
  finder: string
}

interface MinerStats {
  address: string
  hashrate: string
  sharesValid: number
  sharesInvalid: number
  earnings: number
  lastPayout: number
  nextPayout: number
}

// Mock data for demonstration
const mockPoolStats: PoolStats = {
  hashrate: "12.3 TH/s",
  miners: 156,
  blocks: 42,
  lastBlock: 150847,
  difficulty: "1.23T",
  networkHashrate: "45.6 TH/s",
  poolFee: 1.5,
  minPayout: 0.1
}

const mockMiners: Miner[] = [
  {
    address: "nano_1abc123def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh",
    hashrate: "2.1 TH/s",
    shares: 15420,
    lastSeen: Date.now() - 120000, // 2 minutes ago
    earnings: 5.67
  },
  {
    address: "nano_2def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc",
    hashrate: "1.8 TH/s",
    shares: 12890,
    lastSeen: Date.now() - 300000, // 5 minutes ago
    earnings: 4.23
  },
  {
    address: "nano_3ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc456def",
    hashrate: "1.5 TH/s",
    shares: 10567,
    lastSeen: Date.now() - 180000, // 3 minutes ago
    earnings: 3.89
  },
  {
    address: "nano_4jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi",
    hashrate: "1.2 TH/s",
    shares: 8934,
    lastSeen: Date.now() - 600000, // 10 minutes ago
    earnings: 2.45
  },
  {
    address: "nano_5mno345pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl",
    hashrate: "0.9 TH/s",
    shares: 6721,
    lastSeen: Date.now() - 900000, // 15 minutes ago
    earnings: 1.98
  },
  {
    address: "nano_6pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl345mno",
    hashrate: "0.8 TH/s",
    shares: 5432,
    lastSeen: Date.now() - 1200000, // 20 minutes ago
    earnings: 1.67
  },
  {
    address: "nano_7stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl345mno678pqr",
    hashrate: "0.7 TH/s",
    shares: 4321,
    lastSeen: Date.now() - 240000, // 4 minutes ago
    earnings: 1.34
  },
  {
    address: "nano_8vwx234yzab567cde890fgh123abc456def789ghi012jkl345mno678pqr901stu",
    hashrate: "0.6 TH/s",
    shares: 3876,
    lastSeen: Date.now() - 480000, // 8 minutes ago
    earnings: 1.12
  },
  {
    address: "nano_9yzab567cde890fgh123abc456def789ghi012jkl345mno678pqr901stu234vwx",
    hashrate: "0.5 TH/s",
    shares: 2987,
    lastSeen: Date.now() - 360000, // 6 minutes ago
    earnings: 0.89
  },
  {
    address: "nano_0cde890fgh123abc456def789ghi012jkl345mno678pqr901stu234vwx567yzab",
    hashrate: "0.4 TH/s",
    shares: 2156,
    lastSeen: Date.now() - 720000, // 12 minutes ago
    earnings: 0.67
  }
]

const mockBlocks: Block[] = [
  {
    height: 150847,
    hash: "00000000000000000007878ec04bb2b2e12317804810f4c26033585b3f81ffaa",
    timestamp: Date.now() - 300000,
    reward: 6.25,
    difficulty: "1.23T",
    finder: "nano_1abc123def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh"
  },
  {
    height: 150832,
    hash: "00000000000000000008123ec04bb2b2e12317804810f4c26033585b3f81ffbb",
    timestamp: Date.now() - 1800000,
    reward: 6.25,
    difficulty: "1.22T",
    finder: "nano_2def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc"
  },
  {
    height: 150819,
    hash: "00000000000000000009456ec04bb2b2e12317804810f4c26033585b3f81ffcc",
    timestamp: Date.now() - 3600000,
    reward: 6.25,
    difficulty: "1.21T",
    finder: "nano_1abc123def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh"
  },
  {
    height: 150804,
    hash: "0000000000000000000a789ec04bb2b2e12317804810f4c26033585b3f81ffdd",
    timestamp: Date.now() - 5400000,
    reward: 6.25,
    difficulty: "1.20T",
    finder: "nano_3ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc456def"
  },
  {
    height: 150791,
    hash: "0000000000000000000b012ec04bb2b2e12317804810f4c26033585b3f81ffee",
    timestamp: Date.now() - 7200000,
    reward: 6.25,
    difficulty: "1.19T",
    finder: "nano_2def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc"
  }
]

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const { method, query } = req

  // Set CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*')
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type')

  if (method === 'OPTIONS') {
    res.status(200).end()
    return
  }

  if (method === 'GET') {
    const { type, address, limit } = query

    try {
      switch (type) {
        case 'stats':
          return res.status(200).json({
            success: true,
            poolStats: mockPoolStats
          })

        case 'miners':
          const limitNum = limit ? parseInt(limit as string) : 10
          return res.status(200).json({
            success: true,
            miners: mockMiners.slice(0, limitNum)
          })

        case 'blocks':
          const blockLimit = limit ? parseInt(limit as string) : 10
          return res.status(200).json({
            success: true,
            blocks: mockBlocks.slice(0, blockLimit)
          })

        case 'miner':
          if (address) {
            const miner = mockMiners.find(m => m.address === address)
            if (miner) {
              const minerStats: MinerStats = {
                address: miner.address,
                hashrate: miner.hashrate,
                sharesValid: miner.shares,
                sharesInvalid: Math.floor(miner.shares * 0.02), // 2% invalid shares
                earnings: miner.earnings,
                lastPayout: Date.now() - 86400000, // 24 hours ago
                nextPayout: Date.now() + 3600000 // 1 hour from now
              }
              return res.status(200).json({
                success: true,
                miner: minerStats
              })
            }
          }
          return res.status(404).json({
            success: false,
            error: 'Miner not found'
          })

        case 'all':
        default:
          return res.status(200).json({
            success: true,
            poolStats: mockPoolStats,
            topMiners: mockMiners.slice(0, 10),
            recentBlocks: mockBlocks
          })
      }
    } catch (error) {
      console.error('Pool API error:', error)
      return res.status(500).json({
        success: false,
        error: 'Internal server error'
      })
    }
  }

  if (method === 'POST') {
    const { action, address, worker } = req.body

    try {
      switch (action) {
        case 'connect':
          // Mock miner connection
          if (address) {
            return res.status(200).json({
              success: true,
              message: 'Miner connected successfully',
              poolUrl: 'stratum+tcp://pool.nanoo.space:4444',
              difficulty: mockPoolStats.difficulty
            })
          }
          return res.status(400).json({
            success: false,
            error: 'Address required'
          })

        case 'submit':
          // Mock share submission
          const { nonce, hash, difficulty } = req.body
          if (nonce && hash && difficulty) {
            // Simulate 98% acceptance rate
            const accepted = Math.random() > 0.02
            return res.status(200).json({
              success: true,
              accepted,
              message: accepted ? 'Share accepted' : 'Share rejected',
              difficulty: mockPoolStats.difficulty
            })
          }
          return res.status(400).json({
            success: false,
            error: 'Invalid share data'
          })

        case 'getwork':
          // Mock work generation
          return res.status(200).json({
            success: true,
            work: {
              data: "0000000120c7c002d6d7c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5",
              target: "00000000ffff0000000000000000000000000000000000000000000000000000",
              height: mockPoolStats.lastBlock + 1,
              difficulty: mockPoolStats.difficulty
            }
          })

        default:
          return res.status(400).json({
            success: false,
            error: 'Unknown action'
          })
      }
    } catch (error) {
      console.error('Pool API error:', error)
      return res.status(500).json({
        success: false,
        error: 'Internal server error'
      })
    }
  }

  res.setHeader('Allow', ['GET', 'POST', 'OPTIONS'])
  res.status(405).json({
    success: false,
    error: 'Method not allowed'
  })
}