'use client'

import { useState, useEffect } from 'react'
import { Wallet, Send, Download, Eye, EyeOff, Copy, QrCode, Shield, AlertTriangle } from 'lucide-react'

interface WalletData {
  address: string
  balance: number
  transactions: Transaction[]
}

interface Transaction {
  txid: string
  type: 'sent' | 'received'
  amount: number
  address: string
  timestamp: number
  confirmations: number
}

export default function WalletPage() {
  const [isWalletConnected, setIsWalletConnected] = useState(false)
  const [showPrivateKey, setShowPrivateKey] = useState(false)
  const [walletData, setWalletData] = useState<WalletData | null>(null)
  const [sendAmount, setSendAmount] = useState('')
  const [sendAddress, setSendAddress] = useState('')
  const [activeTab, setActiveTab] = useState<'overview' | 'send' | 'receive' | 'settings'>('overview')

  // Mock wallet data
  const mockWalletData: WalletData = {
    address: 'nano1abc123def456ghi789jkl012mno345pqr678stu901vwx234yz567890',
    balance: 1250.75,
    transactions: [
      {
        txid: 'a1b2c3d4e5f6789012345678901234567890123456789012345678901234567890',
        type: 'received',
        amount: 100.0,
        address: 'nano1sender123...',
        timestamp: Date.now() - 3600000,
        confirmations: 12
      },
      {
        txid: 'b2c3d4e5f6789012345678901234567890123456789012345678901234567891',
        type: 'sent',
        amount: 50.25,
        address: 'nano1receiver456...',
        timestamp: Date.now() - 7200000,
        confirmations: 24
      }
    ]
  }

  const connectWallet = () => {
    // Simulate wallet connection
    setIsWalletConnected(true)
    setWalletData(mockWalletData)
  }

  const disconnectWallet = () => {
    setIsWalletConnected(false)
    setWalletData(null)
  }

  const handleSend = () => {
    // TODO: Implement send functionality
    console.log(`Sending ${sendAmount} NANO to ${sendAddress}`)
    alert('Send functionality will be implemented when the network is live')
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
    alert('Copied to clipboard!')
  }

  const formatAddress = (address: string, length = 16) => {
    return `${address.slice(0, length)}...${address.slice(-8)}`
  }

  const formatTime = (timestamp: number) => {
    return new Date(timestamp).toLocaleString()
  }

  if (!isWalletConnected) {
    return (
      <div className="min-h-screen py-8 px-4 sm:px-6 lg:px-8">
        <div className="max-w-4xl mx-auto">
          <div className="text-center mb-12">
            <h1 className="text-4xl font-bold mb-4">
              Nanoochain <span className="text-gradient">Web Wallet</span>
            </h1>
            <p className="text-xl text-dark-300">
              Secure, easy-to-use wallet for managing your Nanoochain assets
            </p>
          </div>

          <div className="card text-center max-w-md mx-auto">
            <Wallet className="h-16 w-16 text-nanoo-400 mx-auto mb-6" />
            <h2 className="text-2xl font-bold mb-4">Connect Your Wallet</h2>
            <p className="text-dark-400 mb-6">
              Connect your wallet to start managing your Nanoochain assets securely.
            </p>
            <button onClick={connectWallet} className="btn-primary w-full mb-4">
              Connect Wallet
            </button>
            <div className="text-sm text-dark-500">
              <Shield className="h-4 w-4 inline mr-1" />
              Your keys never leave your device
            </div>
          </div>

          <div className="mt-12 grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="card text-center">
              <Shield className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
              <h3 className="text-xl font-semibold mb-2">Secure</h3>
              <p className="text-dark-400">Your private keys are encrypted and stored locally</p>
            </div>
            <div className="card text-center">
              <Wallet className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
              <h3 className="text-xl font-semibold mb-2">Easy to Use</h3>
              <p className="text-dark-400">Simple interface for sending and receiving NANO</p>
            </div>
            <div className="card text-center">
              <QrCode className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
              <h3 className="text-xl font-semibold mb-2">QR Codes</h3>
              <p className="text-dark-400">Generate QR codes for easy address sharing</p>
            </div>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-6xl mx-auto">
        {/* Header */}
        <div className="flex justify-between items-center mb-8">
          <h1 className="text-3xl font-bold">My Wallet</h1>
          <button onClick={disconnectWallet} className="btn-secondary">
            Disconnect
          </button>
        </div>

        {/* Balance Card */}
        <div className="card mb-8">
          <div className="flex justify-between items-start">
            <div>
              <div className="text-sm text-dark-400 mb-1">Total Balance</div>
              <div className="text-4xl font-bold text-white mb-2">
                {walletData?.balance.toFixed(2)} <span className="text-2xl text-nanoo-400">NANO</span>
              </div>
              <div className="text-sm text-dark-400">
                Address: {formatAddress(walletData?.address || '')}
                <button
                  onClick={() => copyToClipboard(walletData?.address || '')}
                  className="ml-2 text-nanoo-400 hover:text-nanoo-300"
                >
                  <Copy className="h-4 w-4 inline" />
                </button>
              </div>
            </div>
            <div className="text-right">
              <div className="text-sm text-dark-400 mb-1">USD Value</div>
              <div className="text-2xl font-semibold text-green-400">
                ${(walletData?.balance || 0 * 0.50).toFixed(2)}
              </div>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex space-x-1 mb-8 bg-dark-800 p-1 rounded-lg">
          {[
            { id: 'overview', label: 'Overview' },
            { id: 'send', label: 'Send' },
            { id: 'receive', label: 'Receive' },
            { id: 'settings', label: 'Settings' }
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`flex-1 py-2 px-4 rounded-md text-sm font-medium transition-colors ${
                activeTab === tab.id
                  ? 'bg-nanoo-600 text-white'
                  : 'text-dark-400 hover:text-white hover:bg-dark-700'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* Tab Content */}
        {activeTab === 'overview' && (
          <div className="card">
            <h2 className="text-2xl font-bold mb-6">Recent Transactions</h2>
            <div className="space-y-4">
              {walletData?.transactions.map((tx) => (
                <div key={tx.txid} className="border border-dark-600 rounded-lg p-4 hover:border-nanoo-400 transition-colors">
                  <div className="flex justify-between items-start mb-2">
                    <div className="flex items-center">
                      <div className={`w-3 h-3 rounded-full mr-3 ${
                        tx.type === 'received' ? 'bg-green-400' : 'bg-red-400'
                      }`} />
                      <div>
                        <div className="font-semibold">
                          {tx.type === 'received' ? '+' : '-'}{tx.amount} NANO
                        </div>
                        <div className="text-sm text-dark-400">
                          {tx.type === 'received' ? 'From' : 'To'}: {tx.address}
                        </div>
                      </div>
                    </div>
                    <div className="text-right text-sm text-dark-400">
                      <div>{formatTime(tx.timestamp)}</div>
                      <div>{tx.confirmations} confirmations</div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'send' && (
          <div className="card">
            <h2 className="text-2xl font-bold mb-6">Send NANO</h2>
            <div className="space-y-6">
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-2">
                  Recipient Address
                </label>
                <input
                  type="text"
                  value={sendAddress}
                  onChange={(e) => setSendAddress(e.target.value)}
                  placeholder="nano1..."
                  className="input-field w-full"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-2">
                  Amount (NANO)
                </label>
                <input
                  type="number"
                  value={sendAmount}
                  onChange={(e) => setSendAmount(e.target.value)}
                  placeholder="0.00"
                  className="input-field w-full"
                />
                <div className="text-sm text-dark-400 mt-1">
                  Available: {walletData?.balance.toFixed(2)} NANO
                </div>
              </div>
              <div className="bg-yellow-900/20 border border-yellow-600 rounded-lg p-4">
                <div className="flex items-center text-yellow-400">
                  <AlertTriangle className="h-5 w-5 mr-2" />
                  <span className="font-medium">Network Not Live</span>
                </div>
                <p className="text-sm text-yellow-300 mt-1">
                  Send functionality will be available once the Nanoochain network is live.
                </p>
              </div>
              <button onClick={handleSend} className="btn-primary w-full" disabled>
                <Send className="h-5 w-5 mr-2" />
                Send Transaction
              </button>
            </div>
          </div>
        )}

        {activeTab === 'receive' && (
          <div className="card text-center">
            <h2 className="text-2xl font-bold mb-6">Receive NANO</h2>
            <div className="bg-white p-6 rounded-lg inline-block mb-6">
              <div className="w-48 h-48 bg-gray-200 rounded-lg flex items-center justify-center">
                <QrCode className="h-24 w-24 text-gray-400" />
              </div>
            </div>
            <div className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-dark-300 mb-2">
                  Your Address
                </label>
                <div className="flex items-center space-x-2">
                  <input
                    type="text"
                    value={walletData?.address || ''}
                    readOnly
                    className="input-field flex-1 font-mono text-sm"
                  />
                  <button
                    onClick={() => copyToClipboard(walletData?.address || '')}
                    className="btn-secondary"
                  >
                    <Copy className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'settings' && (
          <div className="card">
            <h2 className="text-2xl font-bold mb-6">Wallet Settings</h2>
            <div className="space-y-6">
              <div>
                <h3 className="text-lg font-semibold mb-3">Security</h3>
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="font-medium">Show Private Key</div>
                      <div className="text-sm text-dark-400">View your wallet's private key</div>
                    </div>
                    <button
                      onClick={() => setShowPrivateKey(!showPrivateKey)}
                      className="btn-secondary"
                    >
                      {showPrivateKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {showPrivateKey && (
                    <div className="bg-red-900/20 border border-red-600 rounded-lg p-4">
                      <div className="flex items-center text-red-400 mb-2">
                        <AlertTriangle className="h-5 w-5 mr-2" />
                        <span className="font-medium">Warning</span>
                      </div>
                      <p className="text-sm text-red-300 mb-3">
                        Never share your private key with anyone. Anyone with access to your private key can control your funds.
                      </p>
                      <div className="font-mono text-sm bg-dark-800 p-3 rounded border">
                        demo_private_key_1234567890abcdef...
                      </div>
                    </div>
                  )}
                </div>
              </div>
              <div>
                <h3 className="text-lg font-semibold mb-3">Backup</h3>
                <button className="btn-secondary">
                  <Download className="h-4 w-4 mr-2" />
                  Export Wallet
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}