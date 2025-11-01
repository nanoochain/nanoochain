import { useState, useEffect } from 'react'
import Head from 'next/head'
import Link from 'next/link'
import { Search, Square, Clock, Hash, Users, TrendingUp } from 'lucide-react'
import Navbar from '../components/Navbar'
import Footer from '../components/Footer'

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

interface NetworkStats {
  blockHeight: number
  difficulty: string
  hashrate: string
  totalSupply: string
  activeNodes: number
}

export default function ExplorerPage() {
  const [searchQuery, setSearchQuery] = useState('')
  const [networkStats, setNetworkStats] = useState<NetworkStats | null>(null)
  const [recentBlocks, setRecentBlocks] = useState<Block[]>([])
  const [recentTransactions, setRecentTransactions] = useState<Transaction[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetchBlockchainData()
  }, [])

  const fetchBlockchainData = async () => {
    try {
      const response = await fetch('/api/blockchain?type=all')
      const data = await response.json()
      
      setNetworkStats(data.networkStats)
      setRecentBlocks(data.recentBlocks)
      setRecentTransactions(data.recentTransactions)
    } catch (error) {
      console.error('Failed to fetch blockchain data:', error)
    } finally {
      setLoading(false)
    }
  }

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault()
    if (searchQuery.trim()) {
      // TODO: Implement search functionality
      alert(`Searching for: ${searchQuery}`)
    }
  }

  const formatTime = (timestamp: number) => {
    return new Date(timestamp).toLocaleString()
  }

  const formatHash = (hash: string) => {
    return `${hash.slice(0, 8)}...${hash.slice(-8)}`
  }

  return (
    <>
      <Head>
        <title>Block Explorer - Nanoo.space</title>
        <meta name="description" content="Explore the Nanoochain blockchain. View blocks, transactions, and network statistics." />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </Head>

      <div className="min-h-screen bg-dark-900 text-white">
        <Navbar />
        
        <main className="py-8">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            {/* Header */}
            <div className="text-center mb-8">
              <h1 className="text-4xl font-bold mb-4">
                <span className="text-gradient">Block Explorer</span>
              </h1>
              <p className="text-xl text-dark-300">
                Explore the Nanoochain blockchain in real-time
              </p>
            </div>

            {/* Search */}
            <div className="mb-8">
              <form onSubmit={handleSearch} className="max-w-2xl mx-auto">
                <div className="relative">
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search by block height, hash, or transaction ID..."
                    className="input-field w-full pl-12 pr-4 py-3 text-lg"
                  />
                  <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 h-5 w-5 text-dark-400" />
                  <button
                    type="submit"
                    className="absolute right-2 top-1/2 transform -translate-y-1/2 btn-primary px-6 py-2"
                  >
                    Search
                  </button>
                </div>
              </form>
            </div>

            {/* Network Statistics */}
            {networkStats && (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-6 mb-8">
                <div className="card text-center">
                  <Square className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{networkStats.blockHeight.toLocaleString()}</div>
                  <div className="text-dark-400">Block Height</div>
                </div>
                <div className="card text-center">
                  <Hash className="h-8 w-8 text-blue-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{networkStats.difficulty}</div>
                  <div className="text-dark-400">Difficulty</div>
                </div>
                <div className="card text-center">
                  <TrendingUp className="h-8 w-8 text-green-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{networkStats.hashrate}</div>
                  <div className="text-dark-400">Network Hashrate</div>
                </div>
                <div className="card text-center">
                  <Users className="h-8 w-8 text-purple-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{networkStats.activeNodes}</div>
                  <div className="text-dark-400">Active Nodes</div>
                </div>
                <div className="card text-center">
                  <Square className="h-8 w-8 text-orange-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{networkStats.totalSupply}</div>
                  <div className="text-dark-400">Total Supply</div>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              {/* Recent Blocks */}
              <div className="card">
                <div className="flex items-center justify-between mb-6">
                  <h2 className="text-2xl font-bold flex items-center">
                    <Square className="h-6 w-6 text-nanoo-400 mr-2" />
                    Recent Blocks
                  </h2>
                  <Link href="/explorer/blocks">
                    <a className="text-nanoo-400 hover:text-nanoo-300 transition-colors">
                      View All →
                    </a>
                  </Link>
                </div>
                
                {loading ? (
                  <div className="text-center py-8">
                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-nanoo-400 mx-auto"></div>
                    <p className="text-dark-400 mt-2">Loading blocks...</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {recentBlocks.map((block) => (
                      <div key={block.height} className="border border-dark-700 rounded-lg p-4 hover:bg-dark-800 transition-colors">
                        <div className="flex justify-between items-start mb-2">
                          <div>
                            <div className="font-semibold text-nanoo-400">Block #{block.height}</div>
                            <div className="text-sm text-dark-400 font-mono">{formatHash(block.hash)}</div>
                          </div>
                          <div className="text-right">
                            <div className="text-sm text-dark-400 flex items-center">
                              <Clock className="h-4 w-4 mr-1" />
                              {formatTime(block.timestamp)}
                            </div>
                          </div>
                        </div>
                        <div className="grid grid-cols-3 gap-4 text-sm">
                          <div>
                            <span className="text-dark-400">Transactions:</span>
                            <span className="ml-1 text-white">{block.transactions}</span>
                          </div>
                          <div>
                            <span className="text-dark-400">Size:</span>
                            <span className="ml-1 text-white">{(block.size / 1024).toFixed(1)} KB</span>
                          </div>
                          <div>
                            <span className="text-dark-400">Difficulty:</span>
                            <span className="ml-1 text-white">{block.difficulty}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Recent Transactions */}
              <div className="card">
                <div className="flex items-center justify-between mb-6">
                  <h2 className="text-2xl font-bold flex items-center">
                    <Hash className="h-6 w-6 text-blue-400 mr-2" />
                    Recent Transactions
                  </h2>
                  <Link href="/explorer/transactions">
                    <a className="text-nanoo-400 hover:text-nanoo-300 transition-colors">
                      View All →
                    </a>
                  </Link>
                </div>
                
                {loading ? (
                  <div className="text-center py-8">
                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-nanoo-400 mx-auto"></div>
                    <p className="text-dark-400 mt-2">Loading transactions...</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {recentTransactions.map((tx) => (
                      <div key={tx.txid} className="border border-dark-700 rounded-lg p-4 hover:bg-dark-800 transition-colors">
                        <div className="flex justify-between items-start mb-2">
                          <div>
                            <div className="text-sm text-dark-400 font-mono">{formatHash(tx.txid)}</div>
                            <div className="text-xs text-dark-500 capitalize">{tx.type}</div>
                          </div>
                          <div className="text-right">
                            <div className="font-semibold text-green-400">{tx.amount} NANO</div>
                            <div className="text-xs text-dark-400">Fee: {tx.fee} NANO</div>
                          </div>
                        </div>
                        <div className="flex justify-between items-center text-sm">
                          <div className="flex items-center text-dark-400">
                            <Clock className="h-4 w-4 mr-1" />
                            {formatTime(tx.timestamp)}
                          </div>
                          <div className="text-dark-400">
                            {tx.confirmations} confirmations
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Network Status Warning */}
            <div className="mt-8 bg-yellow-900/20 border border-yellow-600/30 rounded-lg p-4">
              <div className="flex items-center">
                <div className="flex-shrink-0">
                  <div className="h-3 w-3 bg-yellow-400 rounded-full animate-pulse"></div>
                </div>
                <div className="ml-3">
                  <h3 className="text-sm font-medium text-yellow-400">Network Status</h3>
                  <p className="text-sm text-yellow-300 mt-1">
                    The Nanoochain network is currently in development. Genesis block mining is in progress.
                    All data shown is mock data for demonstration purposes.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </main>

        <Footer />
      </div>
    </>
  )
}