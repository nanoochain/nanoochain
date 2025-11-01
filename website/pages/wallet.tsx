import { useState, useEffect } from 'react'
import Head from 'next/head'
import { Wallet, Send, Download, Eye, EyeOff, Copy, RefreshCw, AlertTriangle, CheckCircle } from 'lucide-react'
import Navbar from '../components/Navbar'
import Footer from '../components/Footer'

interface WalletData {
  address: string
  balance: number
  unconfirmedBalance: number
  transactionCount: number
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

export default function WalletPage() {
  const [walletData, setWalletData] = useState<WalletData | null>(null)
  const [transactions, setTransactions] = useState<Transaction[]>([])
  const [loading, setLoading] = useState(false)
  const [showPrivateKey, setShowPrivateKey] = useState(false)
  const [activeTab, setActiveTab] = useState<'overview' | 'send' | 'receive'>('overview')
  
  // Send form state
  const [sendAddress, setSendAddress] = useState('')
  const [sendAmount, setSendAmount] = useState('')
  const [sendFee, setSendFee] = useState('0.001')
  const [sendLoading, setSendLoading] = useState(false)
  
  // Wallet creation/import state
  const [walletExists, setWalletExists] = useState(false)
  const [importSeed, setImportSeed] = useState('')
  const [showImportForm, setShowImportForm] = useState(false)

  useEffect(() => {
    checkWalletExists()
  }, [])

  const checkWalletExists = () => {
    // Check if wallet exists in localStorage
    const savedWallet = localStorage.getItem('nanoo_wallet')
    if (savedWallet) {
      setWalletExists(true)
      loadWalletData()
    }
  }

  const loadWalletData = async () => {
    setLoading(true)
    try {
      // Simulate API call to get wallet data
      const response = await fetch('/api/wallet?action=getBalance')
      const data = await response.json()
      
      setWalletData(data.wallet)
      setTransactions(data.transactions)
    } catch (error) {
      console.error('Failed to load wallet data:', error)
    } finally {
      setLoading(false)
    }
  }

  const createNewWallet = async () => {
    setLoading(true)
    try {
      const response = await fetch('/api/wallet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'create' })
      })
      const data = await response.json()
      
      // Save wallet to localStorage (in production, use secure storage)
      localStorage.setItem('nanoo_wallet', JSON.stringify(data.wallet))
      setWalletExists(true)
      await loadWalletData()
    } catch (error) {
      console.error('Failed to create wallet:', error)
    } finally {
      setLoading(false)
    }
  }

  const importWallet = async () => {
    if (!importSeed.trim()) return
    
    setLoading(true)
    try {
      const response = await fetch('/api/wallet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'import', seed: importSeed })
      })
      const data = await response.json()
      
      localStorage.setItem('nanoo_wallet', JSON.stringify(data.wallet))
      setWalletExists(true)
      setShowImportForm(false)
      setImportSeed('')
      await loadWalletData()
    } catch (error) {
      console.error('Failed to import wallet:', error)
    } finally {
      setLoading(false)
    }
  }

  const sendTransaction = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!sendAddress || !sendAmount) return
    
    setSendLoading(true)
    try {
      const response = await fetch('/api/wallet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'send',
          to: sendAddress,
          amount: parseFloat(sendAmount),
          fee: parseFloat(sendFee)
        })
      })
      const data = await response.json()
      
      if (data.success) {
        alert(`Transaction sent! TXID: ${data.txid}`)
        setSendAddress('')
        setSendAmount('')
        await loadWalletData()
      } else {
        alert(`Transaction failed: ${data.error}`)
      }
    } catch (error) {
      console.error('Failed to send transaction:', error)
      alert('Transaction failed')
    } finally {
      setSendLoading(false)
    }
  }

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text)
    alert('Copied to clipboard!')
  }

  const formatTime = (timestamp: number) => {
    return new Date(timestamp).toLocaleString()
  }

  const formatHash = (hash: string) => {
    return `${hash.slice(0, 8)}...${hash.slice(-8)}`
  }

  if (!walletExists) {
    return (
      <>
        <Head>
          <title>Web Wallet - Nanoo.space</title>
          <meta name="description" content="Secure web wallet for Nanoochain. Create, import, and manage your NANO tokens." />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
        </Head>

        <div className="min-h-screen bg-dark-900 text-white">
          <Navbar />
          
          <main className="py-8">
            <div className="max-w-2xl mx-auto px-4 sm:px-6 lg:px-8">
              <div className="text-center mb-8">
                <Wallet className="h-16 w-16 text-nanoo-400 mx-auto mb-4" />
                <h1 className="text-4xl font-bold mb-4">
                  <span className="text-gradient">Web Wallet</span>
                </h1>
                <p className="text-xl text-dark-300">
                  Create or import your Nanoochain wallet
                </p>
              </div>

              <div className="card">
                <div className="space-y-6">
                  <div className="bg-yellow-900/20 border border-yellow-600/30 rounded-lg p-4">
                    <div className="flex items-start">
                      <AlertTriangle className="h-5 w-5 text-yellow-400 mt-0.5 mr-3 flex-shrink-0" />
                      <div>
                        <h3 className="text-sm font-medium text-yellow-400">Security Notice</h3>
                        <p className="text-sm text-yellow-300 mt-1">
                          This is a demo wallet. In production, never store private keys in browser storage.
                          Always use hardware wallets or secure key management for real funds.
                        </p>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-4">
                    <button
                      onClick={createNewWallet}
                      disabled={loading}
                      className="btn-primary w-full py-3 text-lg disabled:opacity-50"
                    >
                      {loading ? (
                        <div className="flex items-center justify-center">
                          <RefreshCw className="h-5 w-5 animate-spin mr-2" />
                          Creating Wallet...
                        </div>
                      ) : (
                        'Create New Wallet'
                      )}
                    </button>

                    <div className="text-center">
                      <span className="text-dark-400">or</span>
                    </div>

                    <button
                      onClick={() => setShowImportForm(!showImportForm)}
                      className="btn-secondary w-full py-3 text-lg"
                    >
                      Import Existing Wallet
                    </button>

                    {showImportForm && (
                      <div className="space-y-4 pt-4 border-t border-dark-700">
                        <div>
                          <label className="block text-sm font-medium text-dark-300 mb-2">
                            Seed Phrase or Private Key
                          </label>
                          <textarea
                            value={importSeed}
                            onChange={(e) => setImportSeed(e.target.value)}
                            placeholder="Enter your 12-word seed phrase or private key..."
                            className="input-field w-full h-24 resize-none"
                          />
                        </div>
                        <button
                          onClick={importWallet}
                          disabled={loading || !importSeed.trim()}
                          className="btn-primary w-full py-3 disabled:opacity-50"
                        >
                          {loading ? (
                            <div className="flex items-center justify-center">
                              <RefreshCw className="h-5 w-5 animate-spin mr-2" />
                              Importing...
                            </div>
                          ) : (
                            'Import Wallet'
                          )}
                        </button>
                      </div>
                    )}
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

  return (
    <>
      <Head>
        <title>Web Wallet - Nanoo.space</title>
        <meta name="description" content="Secure web wallet for Nanoochain. Send, receive, and manage your NANO tokens." />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </Head>

      <div className="min-h-screen bg-dark-900 text-white">
        <Navbar />
        
        <main className="py-8">
          <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
            <div className="text-center mb-8">
              <h1 className="text-4xl font-bold mb-4">
                <span className="text-gradient">Web Wallet</span>
              </h1>
              <p className="text-xl text-dark-300">
                Manage your Nanoochain assets
              </p>
            </div>

            {/* Wallet Balance Card */}
            {walletData && (
              <div className="card mb-8">
                <div className="text-center">
                  <div className="text-4xl font-bold text-nanoo-400 mb-2">
                    {walletData.balance.toFixed(8)} NANO
                  </div>
                  {walletData.unconfirmedBalance > 0 && (
                    <div className="text-lg text-yellow-400 mb-4">
                      +{walletData.unconfirmedBalance.toFixed(8)} NANO (Unconfirmed)
                    </div>
                  )}
                  <div className="flex items-center justify-center space-x-4 text-sm text-dark-400">
                    <span>{walletData.transactionCount} transactions</span>
                    <button
                      onClick={loadWalletData}
                      className="flex items-center hover:text-nanoo-400 transition-colors"
                    >
                      <RefreshCw className="h-4 w-4 mr-1" />
                      Refresh
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* Tabs */}
            <div className="flex space-x-1 mb-8 bg-dark-800 rounded-lg p-1">
              {[
                { id: 'overview', label: 'Overview' },
                { id: 'send', label: 'Send' },
                { id: 'receive', label: 'Receive' }
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id as any)}
                  className={`flex-1 py-2 px-4 rounded-md text-sm font-medium transition-colors ${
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
                {/* Wallet Address */}
                <div className="card">
                  <h2 className="text-xl font-bold mb-4">Wallet Address</h2>
                  <div className="flex items-center space-x-2">
                    <code className="flex-1 bg-dark-800 p-3 rounded font-mono text-sm break-all">
                      {walletData?.address}
                    </code>
                    <button
                      onClick={() => copyToClipboard(walletData?.address || '')}
                      className="btn-secondary p-3"
                    >
                      <Copy className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                {/* Recent Transactions */}
                <div className="card">
                  <h2 className="text-xl font-bold mb-4">Recent Transactions</h2>
                  {loading ? (
                    <div className="text-center py-8">
                      <RefreshCw className="h-8 w-8 animate-spin mx-auto mb-2 text-nanoo-400" />
                      <p className="text-dark-400">Loading transactions...</p>
                    </div>
                  ) : transactions.length === 0 ? (
                    <div className="text-center py-8 text-dark-400">
                      No transactions yet
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {transactions.map((tx) => (
                        <div key={tx.txid} className="border border-dark-700 rounded-lg p-4">
                          <div className="flex justify-between items-start mb-2">
                            <div>
                              <div className="flex items-center space-x-2">
                                <span className={`px-2 py-1 rounded text-xs font-medium ${
                                  tx.type === 'received' 
                                    ? 'bg-green-900/30 text-green-400' 
                                    : 'bg-red-900/30 text-red-400'
                                }`}>
                                  {tx.type === 'received' ? 'Received' : 'Sent'}
                                </span>
                                {tx.confirmations >= 6 ? (
                                  <CheckCircle className="h-4 w-4 text-green-400" />
                                ) : (
                                  <span className="text-xs text-yellow-400">
                                    {tx.confirmations}/6 confirmations
                                  </span>
                                )}
                              </div>
                              <div className="text-sm text-dark-400 font-mono mt-1">
                                {formatHash(tx.txid)}
                              </div>
                            </div>
                            <div className="text-right">
                              <div className={`font-semibold ${
                                tx.type === 'received' ? 'text-green-400' : 'text-red-400'
                              }`}>
                                {tx.type === 'received' ? '+' : '-'}{tx.amount} NANO
                              </div>
                              {tx.fee > 0 && (
                                <div className="text-xs text-dark-400">Fee: {tx.fee} NANO</div>
                              )}
                            </div>
                          </div>
                          <div className="text-sm text-dark-400">
                            {formatTime(tx.timestamp)}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {activeTab === 'send' && (
              <div className="card">
                <h2 className="text-xl font-bold mb-6">Send NANO</h2>
                <form onSubmit={sendTransaction} className="space-y-6">
                  <div>
                    <label className="block text-sm font-medium text-dark-300 mb-2">
                      Recipient Address
                    </label>
                    <input
                      type="text"
                      value={sendAddress}
                      onChange={(e) => setSendAddress(e.target.value)}
                      placeholder="Enter recipient address..."
                      className="input-field w-full"
                      required
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-dark-300 mb-2">
                      Amount (NANO)
                    </label>
                    <input
                      type="number"
                      step="0.00000001"
                      value={sendAmount}
                      onChange={(e) => setSendAmount(e.target.value)}
                      placeholder="0.00000000"
                      className="input-field w-full"
                      required
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-dark-300 mb-2">
                      Network Fee (NANO)
                    </label>
                    <input
                      type="number"
                      step="0.00000001"
                      value={sendFee}
                      onChange={(e) => setSendFee(e.target.value)}
                      className="input-field w-full"
                      required
                    />
                  </div>
                  
                  <button
                    type="submit"
                    disabled={sendLoading || !sendAddress || !sendAmount}
                    className="btn-primary w-full py-3 disabled:opacity-50"
                  >
                    {sendLoading ? (
                      <div className="flex items-center justify-center">
                        <RefreshCw className="h-5 w-5 animate-spin mr-2" />
                        Sending...
                      </div>
                    ) : (
                      <div className="flex items-center justify-center">
                        <Send className="h-5 w-5 mr-2" />
                        Send Transaction
                      </div>
                    )}
                  </button>
                </form>
              </div>
            )}

            {activeTab === 'receive' && (
              <div className="card">
                <h2 className="text-xl font-bold mb-6">Receive NANO</h2>
                <div className="text-center">
                  <div className="bg-white p-4 rounded-lg inline-block mb-4">
                    {/* QR Code placeholder */}
                    <div className="w-48 h-48 bg-dark-200 flex items-center justify-center text-dark-600">
                      QR Code
                    </div>
                  </div>
                  <div className="space-y-4">
                    <div>
                      <label className="block text-sm font-medium text-dark-300 mb-2">
                        Your Wallet Address
                      </label>
                      <div className="flex items-center space-x-2">
                        <code className="flex-1 bg-dark-800 p-3 rounded font-mono text-sm break-all">
                          {walletData?.address}
                        </code>
                        <button
                          onClick={() => copyToClipboard(walletData?.address || '')}
                          className="btn-secondary p-3"
                        >
                          <Copy className="h-4 w-4" />
                        </button>
                      </div>
                    </div>
                    <p className="text-sm text-dark-400">
                      Share this address to receive NANO payments. Always verify the address before sharing.
                    </p>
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