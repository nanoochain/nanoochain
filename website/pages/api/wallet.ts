import type { NextApiRequest, NextApiResponse } from 'next'

interface WalletData {
  address: string
  balance: number
  unconfirmedBalance: number
  transactionCount: number
  privateKey?: string
  publicKey?: string
  seed?: string
}

interface Transaction {
  txid: string
  type: 'sent' | 'received'
  amount: number
  fee: number
  confirmations: number
  timestamp: number
  address: string
}

// Mock wallet data
const mockWallet: WalletData = {
  address: "nano_1abc123def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh",
  balance: 125.67890123,
  unconfirmedBalance: 0.5,
  transactionCount: 47,
  privateKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  publicKey: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  seed: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
}

const mockTransactions: Transaction[] = [
  {
    txid: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234567890",
    type: "received",
    amount: 25.0,
    fee: 0,
    confirmations: 12,
    timestamp: Date.now() - 3600000,
    address: "nano_2def456ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc"
  },
  {
    txid: "b2c3d4e5f6789012345678901234567890123456789012345678901234567891",
    type: "sent",
    amount: 10.5,
    fee: 0.001,
    confirmations: 8,
    timestamp: Date.now() - 7200000,
    address: "nano_3ghi789jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc456def"
  },
  {
    txid: "c3d4e5f6789012345678901234567890123456789012345678901234567892",
    type: "received",
    amount: 6.25,
    fee: 0,
    confirmations: 24,
    timestamp: Date.now() - 10800000,
    address: "nano_4jkl012mno345pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi"
  },
  {
    txid: "d4e5f6789012345678901234567890123456789012345678901234567893",
    type: "sent",
    amount: 5.0,
    fee: 0.001,
    confirmations: 18,
    timestamp: Date.now() - 14400000,
    address: "nano_5mno345pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl"
  },
  {
    txid: "e5f6789012345678901234567890123456789012345678901234567894",
    type: "received",
    amount: 100.0,
    fee: 0,
    confirmations: 36,
    timestamp: Date.now() - 18000000,
    address: "nano_6pqr678stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl345mno"
  },
  {
    txid: "f6789012345678901234567890123456789012345678901234567895",
    type: "sent",
    amount: 2.5,
    fee: 0.001,
    confirmations: 42,
    timestamp: Date.now() - 21600000,
    address: "nano_7stu901vwx234yzab567cde890fgh123abc456def789ghi012jkl345mno678pqr"
  }
]

// Utility functions
function generateRandomAddress(): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let result = 'nano_1'
  for (let i = 0; i < 58; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length))
  }
  return result
}

function generateRandomHash(): string {
  const chars = '0123456789abcdef'
  let result = ''
  for (let i = 0; i < 64; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length))
  }
  return result
}

function generateSeedPhrase(): string {
  const words = [
    'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract',
    'absurd', 'abuse', 'access', 'accident', 'account', 'accuse', 'achieve', 'acid',
    'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual'
  ]
  
  const phrase = []
  for (let i = 0; i < 12; i++) {
    phrase.push(words[Math.floor(Math.random() * words.length)])
  }
  return phrase.join(' ')
}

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
    const { action, address } = query

    try {
      switch (action) {
        case 'getBalance':
          return res.status(200).json({
            success: true,
            wallet: mockWallet,
            transactions: mockTransactions
          })

        case 'getTransactions':
          const limit = query.limit ? parseInt(query.limit as string) : 10
          return res.status(200).json({
            success: true,
            transactions: mockTransactions.slice(0, limit)
          })

        case 'getTransaction':
          if (query.txid) {
            const transaction = mockTransactions.find(tx => tx.txid === query.txid)
            if (transaction) {
              return res.status(200).json({
                success: true,
                transaction
              })
            }
          }
          return res.status(404).json({
            success: false,
            error: 'Transaction not found'
          })

        case 'validateAddress':
          if (address) {
            const isValid = (address as string).startsWith('nano_') && (address as string).length === 65
            return res.status(200).json({
              success: true,
              valid: isValid,
              address: address
            })
          }
          return res.status(400).json({
            success: false,
            error: 'Address required'
          })

        default:
          return res.status(400).json({
            success: false,
            error: 'Unknown action'
          })
      }
    } catch (error) {
      console.error('Wallet API error:', error)
      return res.status(500).json({
        success: false,
        error: 'Internal server error'
      })
    }
  }

  if (method === 'POST') {
    const { action } = req.body

    try {
      switch (action) {
        case 'create':
          // Create new wallet
          const newWallet: WalletData = {
            address: generateRandomAddress(),
            balance: 0,
            unconfirmedBalance: 0,
            transactionCount: 0,
            privateKey: generateRandomHash(),
            publicKey: generateRandomHash().substring(0, 32),
            seed: generateSeedPhrase()
          }
          
          return res.status(200).json({
            success: true,
            message: 'Wallet created successfully',
            wallet: newWallet
          })

        case 'import':
          const { seed, privateKey } = req.body
          
          if (!seed && !privateKey) {
            return res.status(400).json({
              success: false,
              error: 'Seed phrase or private key required'
            })
          }

          // Mock wallet import
          const importedWallet: WalletData = {
            address: generateRandomAddress(),
            balance: Math.random() * 1000,
            unconfirmedBalance: 0,
            transactionCount: Math.floor(Math.random() * 50),
            privateKey: privateKey || generateRandomHash(),
            publicKey: generateRandomHash().substring(0, 32),
            seed: seed || generateSeedPhrase()
          }

          return res.status(200).json({
            success: true,
            message: 'Wallet imported successfully',
            wallet: importedWallet
          })

        case 'send':
          const { to, amount, fee } = req.body
          
          if (!to || !amount) {
            return res.status(400).json({
              success: false,
              error: 'Recipient address and amount required'
            })
          }

          // Validate address format
          if (!to.startsWith('nano_') || to.length !== 65) {
            return res.status(400).json({
              success: false,
              error: 'Invalid recipient address'
            })
          }

          // Check balance
          const sendAmount = parseFloat(amount)
          const sendFee = parseFloat(fee) || 0.001
          
          if (sendAmount + sendFee > mockWallet.balance) {
            return res.status(400).json({
              success: false,
              error: 'Insufficient balance'
            })
          }

          // Mock transaction creation
          const txid = generateRandomHash()
          const newTransaction: Transaction = {
            txid,
            type: 'sent',
            amount: sendAmount,
            fee: sendFee,
            confirmations: 0,
            timestamp: Date.now(),
            address: to
          }

          // Add to mock transactions
          mockTransactions.unshift(newTransaction)
          
          // Update mock wallet balance
          mockWallet.balance -= (sendAmount + sendFee)
          mockWallet.transactionCount += 1

          return res.status(200).json({
            success: true,
            message: 'Transaction sent successfully',
            txid,
            transaction: newTransaction
          })

        case 'generateAddress':
          // Generate new receiving address
          return res.status(200).json({
            success: true,
            address: generateRandomAddress()
          })

        case 'backup':
          // Return wallet backup data
          return res.status(200).json({
            success: true,
            backup: {
              address: mockWallet.address,
              seed: mockWallet.seed,
              privateKey: mockWallet.privateKey,
              publicKey: mockWallet.publicKey,
              createdAt: Date.now()
            }
          })

        case 'restore':
          const { backupData } = req.body
          
          if (!backupData || !backupData.seed) {
            return res.status(400).json({
              success: false,
              error: 'Invalid backup data'
            })
          }

          // Mock wallet restoration
          const restoredWallet: WalletData = {
            address: backupData.address || generateRandomAddress(),
            balance: Math.random() * 500,
            unconfirmedBalance: 0,
            transactionCount: Math.floor(Math.random() * 25),
            privateKey: backupData.privateKey || generateRandomHash(),
            publicKey: backupData.publicKey || generateRandomHash().substring(0, 32),
            seed: backupData.seed
          }

          return res.status(200).json({
            success: true,
            message: 'Wallet restored successfully',
            wallet: restoredWallet
          })

        default:
          return res.status(400).json({
            success: false,
            error: 'Unknown action'
          })
      }
    } catch (error) {
      console.error('Wallet API error:', error)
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