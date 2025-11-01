'use client'

import { useState, useEffect } from 'react'
import { Hammer, Users, TrendingUp, Zap, Settings, Award, Clock, Hash } from 'lucide-react'

interface PoolStats {
  hashrate: string
  miners: number
  blocks: number
  lastBlock: string
  difficulty: string
  networkHashrate: string
}

interface MinerStats {
  hashrate: string
  shares: number
  earnings: number
  workers: number
  lastSeen: string
}

export default function PoolPage() {
  const [isConnected, setIsConnected] = useState(false)
  const [minerAddress, setMinerAddress] = useState('')
  const [poolStats, setPoolStats] = useState<PoolStats>({
    hashrate: '0 H/s',
    miners: 0,
    blocks: 0,
    lastBlock: 'N/A',
    difficulty: '0',
    networkHashrate: '0 H/s'
  })
  const [minerStats, setMinerStats] = useState<MinerStats>({
    hashrate: '0 H/s',
    shares: 0,
    earnings: 0,
    workers: 0,
    lastSeen: 'Never'
  })

  // Mock data for demonstration
  useEffect(() => {
    const mockPoolStats: PoolStats = {
      hashrate: '1.23 TH/s',
      miners: 156,
      blocks: 42,
      lastBlock: '2 minutes ago',
      difficulty: '12345678.90',
      networkHashrate: '5.67 TH/s'
    }

    const mockMinerStats: MinerStats = {
      hashrate: '125.5 MH/s',
      shares: 1247,
      earnings: 15.75,
      workers: 3,
      lastSeen: '30 seconds ago'
    }

    setPoolStats(mockPoolStats)
    if (isConnected) {
      setMinerStats(mockMinerStats)
    }
  }, [isConnected])

  const connectToPool = () => {
    if (minerAddress.trim()) {
      setIsConnected(true)
    } else {
      alert('Please enter a valid Nanoochain address')
    }
  }

  const disconnectFromPool = () => {
    setIsConnected(false)
    setMinerAddress('')
  }

  return (
    <div className="min-h-screen py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="text-center mb-12">
          <h1 className="text-4xl font-bold mb-4">
            Nanoochain <span className="text-gradient">Mining Pool</span>
          </h1>
          <p className="text-xl text-dark-300">
            Join our mining pool and earn rewards by securing the Nanoochain network
          </p>
        </div>

        {/* Pool Stats */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <div className="card text-center">
            <Hash className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{poolStats.hashrate}</div>
            <div className="text-dark-400">Pool Hashrate</div>
          </div>
          <div className="card text-center">
            <Users className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{poolStats.miners}</div>
            <div className="text-dark-400">Active Miners</div>
          </div>
          <div className="card text-center">
            <Award className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{poolStats.blocks}</div>
            <div className="text-dark-400">Blocks Found</div>
          </div>
          <div className="card text-center">
            <Clock className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
            <div className="text-2xl font-bold text-white mb-1">{poolStats.lastBlock}</div>
            <div className="text-dark-400">Last Block</div>
          </div>
        </div>

        {!isConnected ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            {/* Connection Form */}
            <div className="card">
              <h2 className="text-2xl font-bold mb-6 flex items-center">
                <Hammer className="h-6 w-6 text-nanoo-400 mr-2" />
                Connect to Pool
              </h2>
              <div className="space-y-6">
                <div>
                  <label className="block text-sm font-medium text-dark-300 mb-2">
                    Nanoochain Address
                  </label>
                  <input
                    type="text"
                    value={minerAddress}
                    onChange={(e) => setMinerAddress(e.target.value)}
                    placeholder="nano1..."
                    className="input-field w-full"
                  />
                  <div className="text-sm text-dark-400 mt-1">
                    Enter your Nanoochain address to receive mining rewards
                  </div>
                </div>
                <button onClick={connectToPool} className="btn-primary w-full">
                  <Hammer className="h-5 w-5 mr-2" />
                  Connect to Pool
                </button>
              </div>
            </div>

            {/* Pool Information */}
            <div className="card">
              <h2 className="text-2xl font-bold mb-6">Pool Information</h2>
              <div className="space-y-4">
                <div className="flex justify-between">
                  <span className="text-dark-400">Pool Fee</span>
                  <span className="font-semibold">1%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-400">Payout Method</span>
                  <span className="font-semibold">PPLNS</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-400">Minimum Payout</span>
                  <span className="font-semibold">1 NANO</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-400">Pool Address</span>
                  <span className="font-semibold font-mono text-sm">pool.nanoo.space:4444</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-dark-400">Stratum Port</span>
                  <span className="font-semibold">4444</span>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-8">
            {/* Miner Stats */}
            <div className="card">
              <div className="flex justify-between items-center mb-6">
                <h2 className="text-2xl font-bold flex items-center">
                  <TrendingUp className="h-6 w-6 text-nanoo-400 mr-2" />
                  Your Mining Stats
                </h2>
                <button onClick={disconnectFromPool} className="btn-secondary">
                  Disconnect
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
                <div className="text-center">
                  <Zap className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{minerStats.hashrate}</div>
                  <div className="text-dark-400">Your Hashrate</div>
                </div>
                <div className="text-center">
                  <Hash className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{minerStats.shares}</div>
                  <div className="text-dark-400">Shares Submitted</div>
                </div>
                <div className="text-center">
                  <Award className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{minerStats.earnings.toFixed(2)}</div>
                  <div className="text-dark-400">Earnings (NANO)</div>
                </div>
                <div className="text-center">
                  <Users className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                  <div className="text-2xl font-bold text-white mb-1">{minerStats.workers}</div>
                  <div className="text-dark-400">Active Workers</div>
                </div>
              </div>
            </div>

            {/* Mining Configuration */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              <div className="card">
                <h3 className="text-xl font-bold mb-4 flex items-center">
                  <Settings className="h-5 w-5 text-nanoo-400 mr-2" />
                  Mining Configuration
                </h3>
                <div className="space-y-4 font-mono text-sm">
                  <div className="bg-dark-800 p-4 rounded-lg">
                    <div className="text-nanoo-400 mb-2">Stratum URL:</div>
                    <div>stratum+tcp://pool.nanoo.space:4444</div>
                  </div>
                  <div className="bg-dark-800 p-4 rounded-lg">
                    <div className="text-nanoo-400 mb-2">Username:</div>
                    <div>{minerAddress}</div>
                  </div>
                  <div className="bg-dark-800 p-4 rounded-lg">
                    <div className="text-nanoo-400 mb-2">Password:</div>
                    <div>x</div>
                  </div>
                </div>
              </div>

              <div className="card">
                <h3 className="text-xl font-bold mb-4">Recent Activity</h3>
                <div className="space-y-3">
                  <div className="flex justify-between items-center py-2 border-b border-dark-600">
                    <span className="text-sm">Share accepted</span>
                    <span className="text-xs text-dark-400">2 minutes ago</span>
                  </div>
                  <div className="flex justify-between items-center py-2 border-b border-dark-600">
                    <span className="text-sm">Worker connected</span>
                    <span className="text-xs text-dark-400">5 minutes ago</span>
                  </div>
                  <div className="flex justify-between items-center py-2 border-b border-dark-600">
                    <span className="text-sm">Share accepted</span>
                    <span className="text-xs text-dark-400">7 minutes ago</span>
                  </div>
                  <div className="flex justify-between items-center py-2">
                    <span className="text-sm">Payout sent</span>
                    <span className="text-xs text-dark-400">1 hour ago</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Mining Software Guide */}
        <div className="card mt-8">
          <h2 className="text-2xl font-bold mb-6">Mining Software</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            <div className="border border-dark-600 rounded-lg p-4">
              <h3 className="text-lg font-semibold mb-2">CPU Mining</h3>
              <p className="text-dark-400 text-sm mb-3">
                Use cpuminer-opt for CPU mining
              </p>
              <div className="bg-dark-800 p-3 rounded font-mono text-xs">
                ./cpuminer -a sha256d -o stratum+tcp://pool.nanoo.space:4444 -u {minerAddress || 'YOUR_ADDRESS'}
              </div>
            </div>
            <div className="border border-dark-600 rounded-lg p-4">
              <h3 className="text-lg font-semibold mb-2">GPU Mining (NVIDIA)</h3>
              <p className="text-dark-400 text-sm mb-3">
                Use ccminer for NVIDIA GPUs
              </p>
              <div className="bg-dark-800 p-3 rounded font-mono text-xs">
                ./ccminer -a sha256d -o stratum+tcp://pool.nanoo.space:4444 -u {minerAddress || 'YOUR_ADDRESS'}
              </div>
            </div>
            <div className="border border-dark-600 rounded-lg p-4">
              <h3 className="text-lg font-semibold mb-2">GPU Mining (AMD)</h3>
              <p className="text-dark-400 text-sm mb-3">
                Use sgminer for AMD GPUs
              </p>
              <div className="bg-dark-800 p-3 rounded font-mono text-xs">
                ./sgminer -k sha256d -o stratum+tcp://pool.nanoo.space:4444 -u {minerAddress || 'YOUR_ADDRESS'}
              </div>
            </div>
          </div>
        </div>

        {/* Coming Soon Notice */}
        <div className="card mt-8 text-center">
          <Clock className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
          <h3 className="text-xl font-semibold mb-2">Pool Coming Soon</h3>
          <p className="text-dark-400">
            The mining pool will be available once the Nanoochain network is live.
            This preview shows the interface and features that will be available.
          </p>
        </div>
      </div>
    </div>
  )
}