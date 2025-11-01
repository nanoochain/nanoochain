import type { NextApiRequest, NextApiResponse } from 'next'

interface NetworkStats {
  blockHeight: number
  difficulty: string
  hashrate: string
  totalSupply: string
  activeNodes: number
}

interface Block {
  height: number
  hash: string
  timestamp: number
  transactions: number
  size: number
  difficulty: string
}

interface Transaction {
  txid: string
  amount: number
  fee: number
  confirmations: number
  timestamp: number
  type: string
}

// Mock data for demonstration
const mockNetworkStats: NetworkStats = {
  blockHeight: 150847,
  difficulty: "1.23T",
  hashrate: "45.6 TH/s",
  totalSupply: "21,000,000",
  activeNodes: 1247
}

const mockBlocks: Block[] = [
  {
    height: 150847,
    hash: "00000000000000000007878ec04bb2b2e12317804810f4c26033585b3f81ffaa",
    timestamp: Date.now() - 300000,
    transactions: 2847,
    size: 1024768,
    difficulty: "1.23T"
  },
  {
    height: 150846,
    hash: "00000000000000000008123ec04bb2b2e12317804810f4c26033585b3f81ffbb",
    timestamp: Date.now() - 900000,
    transactions: 1923,
    size: 876543,
    difficulty: "1.22T"
  },
  {
    height: 150845,
    hash: "00000000000000000009456ec04bb2b2e12317804810f4c26033585b3f81ffcc",
    timestamp: Date.now() - 1500000,
    transactions: 3156,
    size: 1234567,
    difficulty: "1.21T"
  },
  {
    height: 150844,
    hash: "0000000000000000000a789ec04bb2b2e12317804810f4c26033585b3f81ffdd",
    timestamp: Date.now() - 2100000,
    transactions: 2654,
    size: 987654,
    difficulty: "1.20T"
  },
  {
    height: 150843,
    hash: "0000000000000000000b012ec04bb2b2e12317804810f4c26033585b3f81ffee",
    timestamp: Date.now() - 2700000,
    transactions: 1876,
    size: 765432,
    difficulty: "1.19T"
  }
]

const mockTransactions: Transaction[] = [
  {
    txid: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234567890",
    amount: 12.5,
    fee: 0.001,
    confirmations: 6,
    timestamp: Date.now() - 180000,
    type: "transfer"
  },
  {
    txid: "b2c3d4e5f6789012345678901234567890123456789012345678901234567891",
    amount: 25.0,
    fee: 0.002,
    confirmations: 12,
    timestamp: Date.now() - 360000,
    type: "transfer"
  },
  {
    txid: "c3d4e5f6789012345678901234567890123456789012345678901234567892",
    amount: 6.25,
    fee: 0.001,
    confirmations: 3,
    timestamp: Date.now() - 540000,
    type: "coinbase"
  },
  {
    txid: "d4e5f6789012345678901234567890123456789012345678901234567893",
    amount: 100.0,
    fee: 0.005,
    confirmations: 24,
    timestamp: Date.now() - 720000,
    type: "transfer"
  },
  {
    txid: "e5f6789012345678901234567890123456789012345678901234567894",
    amount: 0.5,
    fee: 0.001,
    confirmations: 1,
    timestamp: Date.now() - 900000,
    type: "transfer"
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
    const { type, height, hash, txid } = query

    try {
      switch (type) {
        case 'stats':
          return res.status(200).json({
            success: true,
            networkStats: mockNetworkStats
          })

        case 'blocks':
          return res.status(200).json({
            success: true,
            blocks: mockBlocks
          })

        case 'transactions':
          return res.status(200).json({
            success: true,
            transactions: mockTransactions
          })

        case 'block':
          if (height) {
            const block = mockBlocks.find(b => b.height === parseInt(height as string))
            if (block) {
              return res.status(200).json({
                success: true,
                block: {
                  ...block,
                  transactions: mockTransactions.slice(0, 3) // Mock transactions in block
                }
              })
            }
          }
          if (hash) {
            const block = mockBlocks.find(b => b.hash === hash)
            if (block) {
              return res.status(200).json({
                success: true,
                block: {
                  ...block,
                  transactions: mockTransactions.slice(0, 3)
                }
              })
            }
          }
          return res.status(404).json({
            success: false,
            error: 'Block not found'
          })

        case 'transaction':
          if (txid) {
            const transaction = mockTransactions.find(tx => tx.txid === txid)
            if (transaction) {
              return res.status(200).json({
                success: true,
                transaction: {
                  ...transaction,
                  blockHeight: mockBlocks[0].height,
                  blockHash: mockBlocks[0].hash
                }
              })
            }
          }
          return res.status(404).json({
            success: false,
            error: 'Transaction not found'
          })

        case 'all':
        default:
          return res.status(200).json({
            success: true,
            networkStats: mockNetworkStats,
            recentBlocks: mockBlocks,
            recentTransactions: mockTransactions
          })
      }
    } catch (error) {
      console.error('Blockchain API error:', error)
      return res.status(500).json({
        success: false,
        error: 'Internal server error'
      })
    }
  }

  if (method === 'POST') {
    const { method: rpcMethod, params } = req.body

    try {
      // Mock RPC responses
      switch (rpcMethod) {
        case 'getblockcount':
          return res.status(200).json({
            result: mockNetworkStats.blockHeight,
            error: null,
            id: 1
          })

        case 'getdifficulty':
          return res.status(200).json({
            result: parseFloat(mockNetworkStats.difficulty.replace('T', '')),
            error: null,
            id: 1
          })

        case 'getnetworkhashps':
          return res.status(200).json({
            result: parseFloat(mockNetworkStats.hashrate.replace(' TH/s', '')) * 1e12,
            error: null,
            id: 1
          })

        case 'getblock':
          if (params && params[0]) {
            const blockHash = params[0]
            const block = mockBlocks.find(b => b.hash === blockHash)
            if (block) {
              return res.status(200).json({
                result: {
                  hash: block.hash,
                  height: block.height,
                  time: Math.floor(block.timestamp / 1000),
                  nTx: block.transactions,
                  size: block.size,
                  difficulty: block.difficulty,
                  tx: mockTransactions.slice(0, 3).map(tx => tx.txid)
                },
                error: null,
                id: 1
              })
            }
          }
          return res.status(200).json({
            result: null,
            error: { code: -5, message: 'Block not found' },
            id: 1
          })

        case 'getrawtransaction':
          if (params && params[0]) {
            const txid = params[0]
            const transaction = mockTransactions.find(tx => tx.txid === txid)
            if (transaction) {
              return res.status(200).json({
                result: {
                  txid: transaction.txid,
                  size: 250,
                  version: 1,
                  locktime: 0,
                  vin: [{ txid: 'prev_tx', vout: 0 }],
                  vout: [{ value: transaction.amount, n: 0 }],
                  confirmations: transaction.confirmations,
                  time: Math.floor(transaction.timestamp / 1000),
                  blocktime: Math.floor(transaction.timestamp / 1000)
                },
                error: null,
                id: 1
              })
            }
          }
          return res.status(200).json({
            result: null,
            error: { code: -5, message: 'Transaction not found' },
            id: 1
          })

        default:
          return res.status(200).json({
            result: null,
            error: { code: -32601, message: 'Method not found' },
            id: 1
          })
      }
    } catch (error) {
      console.error('RPC error:', error)
      return res.status(500).json({
        result: null,
        error: { code: -32603, message: 'Internal error' },
        id: 1
      })
    }
  }

  res.setHeader('Allow', ['GET', 'POST', 'OPTIONS'])
  res.status(405).json({
    success: false,
    error: 'Method not allowed'
  })
}