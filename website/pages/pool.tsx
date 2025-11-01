import { useState, useEffect } from 'react'
import Head from 'next/head'
import { Hammer, Users, Zap, TrendingUp, Settings, Download, AlertCircle, CheckCircle, Clock } from 'lucide-react'
import Navbar from '../components/Navbar'
import Footer from '../components/Footer'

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

export default function PoolPage() {
  const [poolStats, setPoolStats] = useState<PoolStats | null>(null)
  const [topMiners, setTopMiners] = useState<Miner[]>([])
  const [recentBlocks, setRecentBlocks] = useState<Block[]>([])
  const [minerStats, setMinerStats] = useState<MinerStats | null>(null)
  const [minerAddress, setMinerAddress] = useState('')
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<'overview' | 'miners' | 'blocks' | 'connect'>('overview')

  useEffect(() => {
    fetchPoolData()
  }, [])

  const fetchPoolData = async () => {
    try {
      const response = await fetch('/api/pool?type=all')
      const data = await response.json()
      
      setPoolStats(data.poolStats)
      setTopMiners(data.topMiners)
      setRecentBlocks(data.recentBlocks)
    } catch (error) {
      console.error('Failed to fetch pool data:', error)
    } finally {
      setLoading(false)
    }
  }

  const searchMiner = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!minerAddress.trim()) return

    try {
      const response = await fetch(`/api/pool?type=miner&address=${minerAddress}`)
      const data = await response.json()
      setMinerStats(data.miner)
    } catch (error) {
      console.error('Failed to fetch miner stats:', error)
      alert('Miner not found')
    }
  }

  const formatTime = (timestamp: number) => {
    return new Date(timestamp).toLocaleString()
  }

  const formatHash = (hash: string) => {
    return `${hash.slice(0, 8)}...${hash.slice(-8)}`
  }

  const formatAddress = (address: string) => {
    return `${address.slice(0, 6)}...${address.slice(-6)}`
  }

  const getStatusColor = (lastSeen: number) => {
    const now = Date.now()
    const diff = now - lastSeen
    if (diff < 5 * 60 * 1000) return 'text-green-400' // 5 minutes
    if (diff < 30 * 60 * 1000) return 'text-yellow-400' // 30 minutes
    return 'text-red-400'
  }

  return (
    <>
      <Head>
        <title>Mining Pool - Nanoo.space</title>
        <meta name="description" content="Join the Nanoochain mining pool. Mine NANO tokens with competitive fees and reliable payouts." />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </Head>

      <div className="min-h-screen bg-dark-900 text-white">
        <Navbar />
        
        <main className="py-8">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            {/* Header */}
            <div className="text-center mb-8">
              <h1 className="text-4xl font-bold mb-4">
                <span className="text-gradient">Mining Pool</span>
              </h1>
              <p className="text-xl text-dark-300">
                Join the Nanoochain mining community
              </p>
            </div>

            {/* Pool Statistics */}
            {poolStats && (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
                <div className="card text-center">
                  <Zap className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{poolStats.hashrate}</div>
                  <div className="text-dark-400">Pool Hashrate</div>
                </div>
                <div className="card text-center">
                  <Users className="h-8 w-8 text-blue-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{poolStats.miners}</div>
                  <div className="text-dark-400">Active Miners</div>
                </div>
                <div className="card text-center">
                  <Hammer className="h-8 w-8 text-green-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{poolStats.blocks}</div>
                  <div className="text-dark-400">Blocks Found</div>
                </div>
                <div className="card text-center">
                  <TrendingUp className="h-8 w-8 text-purple-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{poolStats.poolFee}%</div>
                  <div className="text-dark-400">Pool Fee</div>
                </div>
              </div>
            )}

            {/* Tabs */}
            <div className="flex space-x-1 mb-8 bg-dark-800 rounded-lg p-1 overflow-x-auto">
              {[
                { id: 'overview', label: 'Overview' },
                { id: 'miners', label: 'Miners' },
                { id: 'blocks', label: 'Blocks' },
                { id: 'connect', label: 'Connect' }
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id as any)}
                  className={`flex-shrink-0 py-2 px-4 rounded-md text-sm font-medium transition-colors ${
                    activeTab === tab.id
                      ? 'bg-nanoo-600 text-white'
                      : 'text-dark-300 hover:text-white hover:bg-dark-700'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* Tab Content */}
            {activeTab === 'overview' && (
              <div className="space-y-8">
                {/* Pool Information */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                  <div className="card">
                    <h2 className="text-xl font-bold mb-4">Pool Information</h2>
                    <div className="space-y-3">
                      <div className="flex justify-between">
                        <span className="text-dark-400">Network Hashrate:</span>
                        <span className="text-white">{poolStats?.networkHashrate}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-dark-400">Pool Share:</span>
                        <span className="text-white">
                          {poolStats && ((parseFloat(poolStats.hashrate) / parseFloat(poolStats.networkHashrate)) * 100).toFixed(2)}%
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-dark-400">Current Difficulty:</span>
                        <span className="text-white">{poolStats?.difficulty}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-dark-400">Last Block:</span>
                        <span className="text-white">#{poolStats?.lastBlock}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-dark-400">Minimum Payout:</span>
                        <span className="text-white">{poolStats?.minPayout} NANO</span>
                      </div>
                    </div>
                  </div>

                  <div className="card">
                    <h2 className="text-xl font-bold mb-4">Miner Lookup</h2>
                    <form onSubmit={searchMiner} className="space-y-4">
                      <div>
                        <input
                          type="text"
                          value={minerAddress}
                          onChange={(e) => setMinerAddress(e.target.value)}
                          placeholder="Enter your wallet address..."
                          className="input-field w-full"
                        />
                      </div>
                      <button
                        type="submit"
                        className="btn-primary w-full"
                      >
                        Search Miner Stats
                      </button>
                    </form>

                    {minerStats && (
                      <div className="mt-6 p-4 bg-dark-800 rounded-lg">
                        <h3 className="font-semibold mb-3">Miner Statistics</h3>
                        <div className="space-y-2 text-sm">
                          <div className="flex justify-between">
                            <span className="text-dark-400">Address:</span>
                            <span className="text-white font-mono">{formatAddress(minerStats.address)}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-dark-400">Hashrate:</span>
                            <span className="text-white">{minerStats.hashrate}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-dark-400">Valid Shares:</span>
                            <span className="text-green-400">{minerStats.sharesValid}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-dark-400">Invalid Shares:</span>
                            <span className="text-red-400">{minerStats.sharesInvalid}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-dark-400">Earnings:</span>
                            <span className="text-nanoo-400">{minerStats.earnings} NANO</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-dark-400">Next Payout:</span>
                            <span className="text-white">{formatTime(minerStats.nextPayout)}</span>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Network Status */}
                <div className="bg-yellow-900/20 border border-yellow-600/30 rounded-lg p-4">
                  <div className="flex items-center">
                    <AlertCircle className="h-5 w-5 text-yellow-400 mr-3" />
                    <div>
                      <h3 className="text-sm font-medium text-yellow-400">Pool Status</h3>
                      <p className="text-sm text-yellow-300 mt-1">
                        The mining pool is currently in development. Genesis block mining is in progress.
                        Pool statistics shown are mock data for demonstration purposes.
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'miners' && (
              <div className="card">
                <h2 className="text-xl font-bold mb-6">Top Miners</h2>
                {loading ? (
                  <div className="text-center py-8">
                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-nanoo-400 mx-auto"></div>
                    <p className="text-dark-400 mt-2">Loading miners...</p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full">
                      <thead>
                        <tr className="border-b border-dark-700">
                          <th className="text-left py-3 px-4 text-dark-400">Rank</th>
                          <th className="text-left py-3 px-4 text-dark-400">Address</th>
                          <th className="text-left py-3 px-4 text-dark-400">Hashrate</th>
                          <th className="text-left py-3 px-4 text-dark-400">Shares</th>
                          <th className="text-left py-3 px-4 text-dark-400">Earnings</th>
                          <th className="text-left py-3 px-4 text-dark-400">Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {topMiners.map((miner, index) => (
                          <tr key={miner.address} className="border-b border-dark-800 hover:bg-dark-800">
                            <td className="py-3 px-4 font-semibold text-nanoo-400">#{index + 1}</td>
                            <td className="py-3 px-4 font-mono text-sm">{formatAddress(miner.address)}</td>
                            <td className="py-3 px-4">{miner.hashrate}</td>
                            <td className="py-3 px-4">{miner.shares.toLocaleString()}</td>
                            <td className="py-3 px-4 text-green-400">{miner.earnings} NANO</td>
                            <td className="py-3 px-4">
                              <span className={`flex items-center ${getStatusColor(miner.lastSeen)}`}>
                                <div className="w-2 h-2 rounded-full bg-current mr-2"></div>
                                {Date.now() - miner.lastSeen < 5 * 60 * 1000 ? 'Online' : 'Offline'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === 'blocks' && (
              <div className="card">
                <h2 className="text-xl font-bold mb-6">Recent Blocks</h2>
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
                            <div className="font-semibold text-nanoo-400 flex items-center">
                              <CheckCircle className="h-4 w-4 mr-2" />
                              Block #{block.height}
                            </div>
                            <div className="text-sm text-dark-400 font-mono">{formatHash(block.hash)}</div>
                          </div>
                          <div className="text-right">
                            <div className="font-semibold text-green-400">{block.reward} NANO</div>
                            <div className="text-sm text-dark-400 flex items-center">
                              <Clock className="h-4 w-4 mr-1" />
                              {formatTime(block.timestamp)}
                            </div>
                          </div>
                        </div>
                        <div className="grid grid-cols-2 gap-4 text-sm">
                          <div>
                            <span className="text-dark-400">Found by:</span>
                            <span className="ml-1 text-white font-mono">{formatAddress(block.finder)}</span>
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
            )}

            {activeTab === 'connect' && (
              <div className="space-y-8">
                <div className="card">
                  <h2 className="text-xl font-bold mb-6 flex items-center">
                    <Hammer className="h-6 w-6 text-nanoo-400 mr-2" />
                    Connect to Pool
                  </h2>
                  
                  <div className="space-y-6">
                    <div className="bg-blue-900/20 border border-blue-600/30 rounded-lg p-4">
                      <h3 className="text-lg font-semibold text-blue-400 mb-2">Pool Connection Details</h3>
                      <div className="space-y-2 text-sm">
                        <div className="flex justify-between">
                          <span className="text-dark-400">Pool URL:</span>
                          <code className="text-white bg-dark-800 px-2 py-1 rounded">stratum+tcp://pool.nanoo.space:4444</code>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-dark-400">Port:</span>
                          <code className="text-white bg-dark-800 px-2 py-1 rounded">4444</code>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-dark-400">Algorithm:</span>
                          <code className="text-white bg-dark-800 px-2 py-1 rounded">SHA-256</code>
                        </div>
                      </div>
                    </div>

                    <div>
                      <h3 className="text-lg font-semibold mb-4">Mining Software Configuration</h3>
                      <div className="space-y-4">
                        <div>
                          <h4 className="font-medium mb-2">CGMiner / BFGMiner</h4>
                          <code className="block bg-dark-800 p-3 rounded text-sm overflow-x-auto">
                            cgminer --url stratum+tcp://pool.nanoo.space:4444 --user YOUR_WALLET_ADDRESS --pass x
                          </code>
                        </div>
                        
                        <div>
                          <h4 className="font-medium mb-2">CPUMiner</h4>
                          <code className="block bg-dark-800 p-3 rounded text-sm overflow-x-auto">
                            cpuminer -a sha256d -o stratum+tcp://pool.nanoo.space:4444 -u YOUR_WALLET_ADDRESS -p x
                          </code>
                        </div>
                        
                        <div>
                          <h4 className="font-medium mb-2">NiceHash</h4>
                          <code className="block bg-dark-800 p-3 rounded text-sm overflow-x-auto">
                            stratum+tcp://pool.nanoo.space:4444
                          </code>
                        </div>
                      </div>
                    </div>

                    <div className="bg-green-900/20 border border-green-600/30 rounded-lg p-4">
                      <h3 className="text-lg font-semibold text-green-400 mb-2">Getting Started</h3>
                      <ol className="list-decimal list-inside space-y-2 text-sm text-green-300">
                        <li>Create a Nanoochain wallet address</li>
                        <li>Download and configure your mining software</li>
                        <li>Replace "YOUR_WALLET_ADDRESS" with your actual wallet address</li>
                        <li>Start mining and monitor your progress on this page</li>
                        <li>Payouts are processed automatically when you reach the minimum threshold</li>
                      </ol>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                      <div className="card bg-dark-800">
                        <h4 className="font-semibold mb-3">Pool Features</h4>
                        <ul className="space-y-2 text-sm text-dark-300">
                          <li className="flex items-center">
                            <CheckCircle className="h-4 w-4 text-green-400 mr-2" />
                            Low {poolStats?.poolFee}% pool fee
                          </li>
                          <li className="flex items-center">
                            <CheckCircle className="h-4 w-4 text-green-400 mr-2" />
                            Automatic payouts
                          </li>
                          <li className="flex items-center">
                            <CheckCircle className="h-4 w-4 text-green-400 mr-2" />
                            Real-time statistics
                          </li>
                          <li className="flex items-center">
                            <CheckCircle className="h-4 w-4 text-green-400 mr-2" />
                            PPLNS reward system
                          </li>
                          <li className="flex items-center">
                            <CheckCircle className="h-4 w-4 text-green-400 mr-2" />
                            DDoS protection
                          </li>
                        </ul>
                      </div>

                      <div className="card bg-dark-800">
                        <h4 className="font-semibold mb-3">Download Miners</h4>
                        <div className="space-y-3">
                          <a
                            href="#"
                            className="flex items-center justify-between p-3 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                          >
                            <div>
                              <div className="font-medium">CGMiner</div>
                              <div className="text-sm text-dark-400">ASIC/FPGA Miner</div>
                            </div>
                            <Download className="h-4 w-4" />
                          </a>
                          <a
                            href="#"
                            className="flex items-center justify-between p-3 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                          >
                            <div>
                              <div className="font-medium">CPUMiner</div>
                              <div className="text-sm text-dark-400">CPU Miner</div>
                            </div>
                            <Download className="h-4 w-4" />
                          </a>
                          <a
                            href="#"
                            className="flex items-center justify-between p-3 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                          >
                            <div>
                              <div className="font-medium">BFGMiner</div>
                              <div className="text-sm text-dark-400">Multi-device Miner</div>
                            </div>
                            <Download className="h-4 w-4" />
                          </a>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </main>

        <Footer />
      </div>
    </>
  )
}