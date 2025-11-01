import { NextRequest, NextResponse } from 'next/server'

// Mock blockchain data - will be replaced with real RPC calls when network is live
const mockBlockchainData = {
  networkStats: {
    blockHeight: 1000,
    difficulty: '12345678.90',
    hashrate: '1.23 TH/s',
    totalSupply: '21000000 NANO',
    activeNodes: 156
  },
  recentBlocks: [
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
  ],
  recentTransactions: [
    {
      txid: 'a1b2c3d4e5f6789012345678901234567890123456789012345678901234567890',
      amount: 50.0,
      fee: 0.001,
      confirmations: 6,
      timestamp: Date.now() - 300000,
      type: 'transfer'
    },
    {
      txid: 'b2c3d4e5f6789012345678901234567890123456789012345678901234567891',
      amount: 25.5,
      fee: 0.001,
      confirmations: 12,
      timestamp: Date.now() - 600000,
      type: 'transfer'
    }
  ]
}

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url)
  const type = searchParams.get('type')

  try {
    switch (type) {
      case 'stats':
        return NextResponse.json(mockBlockchainData.networkStats)
      
      case 'blocks':
        return NextResponse.json(mockBlockchainData.recentBlocks)
      
      case 'transactions':
        return NextResponse.json(mockBlockchainData.recentTransactions)
      
      case 'all':
      default:
        return NextResponse.json(mockBlockchainData)
    }
  } catch (error) {
    return NextResponse.json(
      { error: 'Failed to fetch blockchain data' },
      { status: 500 }
    )
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { method, params } = body

    // Mock RPC responses - will be replaced with real RPC calls
    switch (method) {
      case 'getblockcount':
        return NextResponse.json({ result: 1000 })
      
      case 'getdifficulty':
        return NextResponse.json({ result: 12345678.90 })
      
      case 'getnetworkhashps':
        return NextResponse.json({ result: 1230000000000 }) // 1.23 TH/s in H/s
      
      default:
        return NextResponse.json(
          { error: 'Method not supported' },
          { status: 400 }
        )
    }
  } catch (error) {
    return NextResponse.json(
      { error: 'Invalid request' },
      { status: 400 }
    )
  }
}