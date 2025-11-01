'use client'

import { useState, useEffect } from 'react'
import { Search, Square, Hash, Clock, Users, TrendingUp } from 'lucide-react'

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
}

export default function ExplorerPage() {
  const [searchQuery, setSearchQuery] = useState('')
  const [searchType, setSearchType] = useState<'block' | 'transaction' | 'address'>('block')
  const [recentBlocks, setRecentBlocks] = useState<Block[]>([])
  const [recentTransactions, setRecentTransactions] = useState<Transaction[]>([])
  const [networkStats, setNetworkStats] = useState({
    blockHeight: 0,
    difficulty: '0',
    hashrate: '0 H/s',
    totalSupply: '0 NANO'
  })

  // Mock data for demonstration
  useEffect(() => {
    // Simulate fetching recent blocks
    const mockBlocks: Block[] = [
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

    const mockTransactions: Transaction[] = [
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

    setRecentBlocks(mockBlocks)
    setRecentTransactions(mockTransactions)
    setNetworkStats({
      blockHeight: 1000,
      difficulty: '12345678.90',
      hashrate: '1.23 TH/s',
      totalSupply: '21000000 NANO'
    })
  }, [])

  const handleSearch = () => {
    // TODO: Implement search functionality
    console.log(`Searching for ${searchType}: ${searchQuery}`)
  }

  const formatTime = (timestamp: number) => {
    return new Date(timestamp).toLocaleString()
  }

  const formatHash = (hash: string, length = 16) => {
    return `${hash.slice(0, length)}...${hash.slice(-8)}`
  }

  return (
    <div className="min-h-screen py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="text-center mb-12">
          <h1 className="text-4xl font-bold mb-4">
            Nanoochain <span className="text-gradient">Block Explorer</span>
          </h1>
          <p className="text-xl text-dark-300">
            Explore blocks, transactions, and addresses on the Nanoochain network
          </p>
        </div>

        {/* Search Section */}
        <div className="card mb-8">
          <div className="flex flex-col md:flex-row gap-4">
            <select
              value={searchType}
              onChange={(e) => setSearchType(e.target.value as any)}
              className="input-field md:w-32"
            >
              <option value="block">Block</option>
              <option value="transaction">Transaction</option>
              <option value="address">Address</option>
            </select>
            <div className="flex-1 relative">
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={`Enter ${searchType} hash or number...`}
                className="input-field w-full pr-12"
              />
              <button
                onClick={handleSearch}
                className="absolute right-2 top-1/2 transform -translate-y-1/2 p-2 text-nanoo-400 hover:text-nanoo-300"
              >
                <Search className="h-5 w-5" />
              </button>
            </div>
          </div>
        </div>

        {/* Network Stats */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <div className="card text-center">
            <Square className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{networkStats.blockHeight.toLocaleString()}</div>
            <div className="text-dark-400">Block Height</div>
          </div>
          <div className="card text-center">
            <Hash className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{networkStats.hashrate}</div>
            <div className="text-dark-400">Network Hashrate</div>
          </div>
          <div className="card text-center">
            <TrendingUp className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{networkStats.difficulty}</div>
            <div className="text-dark-400">Difficulty</div>
          </div>
          <div className="card text-center">
            <Users className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{networkStats.totalSupply}</div>
            <div className="text-dark-400">Total Supply</div>
          </div>
        </div>

        {/* Recent Blocks and Transactions */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          {/* Recent Blocks */}
          <div className="card">
            <h2 className="text-2xl font-bold mb-6 flex items-center">
              <Square className="h-6 w-6 text-nanoo-400 mr-2" />
              Recent Blocks
            </h2>
            <div className="space-y-4">
              {recentBlocks.map((block) => (
                <div key={block.height} className="border border-dark-600 rounded-lg p-4 hover:border-nanoo-400 transition-colors">
                  <div className="flex justify-between items-start mb-2">
                    <div className="font-semibold text-nanoo-400">Block #{block.height}</div>
                    <div className="text-sm text-dark-400">{formatTime(block.timestamp)}</div>
                  </div>
                  <div className="text-sm text-dark-300 mb-2">
                    Hash: <span className="font-mono">{formatHash(block.hash)}</span>
                  </div>
                  <div className="flex justify-between text-sm text-dark-400">
                    <span>{block.transactions} transactions</span>
                    <span>{(block.size / 1024).toFixed(1)} KB</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Recent Transactions */}
          <div className="card">
            <h2 className="text-2xl font-bold mb-6 flex items-center">
              <Hash className="h-6 w-6 text-nanoo-400 mr-2" />
              Recent Transactions
            </h2>
            <div className="space-y-4">
              {recentTransactions.map((tx) => (
                <div key={tx.txid} className="border border-dark-600 rounded-lg p-4 hover:border-nanoo-400 transition-colors">
                  <div className="flex justify-between items-start mb-2">
                    <div className="font-semibold text-nanoo-400">{tx.amount} NANO</div>
                    <div className="text-sm text-dark-400">{formatTime(tx.timestamp)}</div>
                  </div>
                  <div className="text-sm text-dark-300 mb-2">
                    TxID: <span className="font-mono">{formatHash(tx.txid)}</span>
                  </div>
                  <div className="flex justify-between text-sm text-dark-400">
                    <span>Fee: {tx.fee} NANO</span>
                    <span>{tx.confirmations} confirmations</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Coming Soon Notice */}
        <div className="card mt-8 text-center">
          <Clock className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
          <h3 className="text-xl font-semibold mb-2">Full Explorer Coming Soon</h3>
          <p className="text-dark-400">
            The complete block explorer with real-time data will be available once the Nanoochain network is live.
            This preview shows the interface and features that will be available.
          </p>
        </div>
      </div>
    </div>
  )
}