import Link from 'next/link'
import Head from 'next/head'
import { Search, Wallet, Hammer, TrendingUp, Shield, Zap } from 'lucide-react'
import Navbar from '../components/Navbar'
import Footer from '../components/Footer'

export default function HomePage() {
  const features = [
    {
      icon: Search,
      title: 'Block Explorer',
      description: 'Explore blocks, transactions, and addresses on the Nanoochain network',
      href: '/explorer',
      color: 'text-blue-400'
    },
    {
      icon: Wallet,
      title: 'Web Wallet',
      description: 'Secure, easy-to-use wallet for managing your Nanoochain assets',
      href: '/wallet',
      color: 'text-green-400'
    },
    {
      icon: Hammer,
      title: 'Mining Pool',
      description: 'Join our mining pool and earn rewards by securing the network',
      href: '/pool',
      color: 'text-orange-400'
    }
  ]

  const stats = [
    { label: 'Network Hashrate', value: 'Coming Soon', icon: TrendingUp },
    { label: 'Active Miners', value: 'Coming Soon', icon: Hammer },
    { label: 'Total Blocks', value: 'Coming Soon', icon: Search },
    { label: 'Market Cap', value: 'Coming Soon', icon: TrendingUp }
  ]

  return (
    <>
      <Head>
        <title>Nanoochain.com - Official Nanoochain Network</title>
        <meta name="description" content="The official web interface for the Nanoochain cryptocurrency network. Explore blocks, manage your wallet, and join our mining pool." />
        <meta name="keywords" content="nanoochain, blockchain, cryptocurrency, mining, wallet, explorer" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <link rel="icon" href="/favicon.ico" />
      </Head>

      <div className="min-h-screen bg-dark-900 text-white">
        <Navbar />
        
        <main>
          {/* Hero Section */}
          <section className="relative py-20 px-4 sm:px-6 lg:px-8">
            <div className="max-w-7xl mx-auto text-center">
              <h1 className="text-4xl md:text-6xl font-bold mb-6">
                Welcome to{' '}
                <span className="text-gradient">Nanoochain</span>
              </h1>
              <p className="text-xl md:text-2xl text-dark-300 mb-8 max-w-3xl mx-auto">
                The next-generation blockchain platform focused on efficiency, security, and decentralization.
                Explore, transact, and mine with our comprehensive suite of tools.
              </p>
              <div className="flex flex-col sm:flex-row gap-4 justify-center">
                <Link href="/explorer">
                  <a className="btn-primary text-lg px-8 py-3">
                    Explore Network
                  </a>
                </Link>
                <Link href="/wallet">
                  <a className="btn-secondary text-lg px-8 py-3">
                    Open Wallet
                  </a>
                </Link>
              </div>
            </div>
          </section>

          {/* Features Section */}
          <section className="py-20 px-4 sm:px-6 lg:px-8 bg-dark-800">
            <div className="max-w-7xl mx-auto">
              <h2 className="text-3xl md:text-4xl font-bold text-center mb-12">
                Platform Features
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
                {features.map((feature) => {
                  const Icon = feature.icon
                  return (
                    <Link key={feature.title} href={feature.href}>
                      <a className="card hover:bg-dark-700 transition-colors duration-200 group">
                        <Icon className={`h-12 w-12 ${feature.color} mb-4 group-hover:scale-110 transition-transform duration-200`} />
                        <h3 className="text-xl font-semibold mb-3">{feature.title}</h3>
                        <p className="text-dark-400">{feature.description}</p>
                      </a>
                    </Link>
                  )
                })}
              </div>
            </div>
          </section>

          {/* Stats Section */}
          <section className="py-20 px-4 sm:px-6 lg:px-8">
            <div className="max-w-7xl mx-auto">
              <h2 className="text-3xl md:text-4xl font-bold text-center mb-12">
                Network Statistics
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
                {stats.map((stat) => {
                  const Icon = stat.icon
                  return (
                    <div key={stat.label} className="card text-center">
                      <Icon className="h-8 w-8 text-nanoo-400 mx-auto mb-3" />
                      <div className="text-2xl font-bold text-white mb-1">{stat.value}</div>
                      <div className="text-dark-400">{stat.label}</div>
                    </div>
                  )
                })}
              </div>
            </div>
          </section>

          {/* About Section */}
          <section className="py-20 px-4 sm:px-6 lg:px-8 bg-dark-800">
            <div className="max-w-4xl mx-auto text-center">
              <h2 className="text-3xl md:text-4xl font-bold mb-8">
                About Nanoochain
              </h2>
              <p className="text-lg text-dark-300 mb-8">
                Nanoochain is a cutting-edge blockchain network designed for the future of decentralized applications.
                Built with efficiency and security in mind, our platform provides the tools and infrastructure
                needed for the next generation of blockchain innovation.
              </p>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mt-12">
                <div className="text-center">
                  <Shield className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
                  <h3 className="text-xl font-semibold mb-2">Secure</h3>
                  <p className="text-dark-400">Advanced cryptographic security protecting your assets</p>
                </div>
                <div className="text-center">
                  <Zap className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
                  <h3 className="text-xl font-semibold mb-2">Fast</h3>
                  <p className="text-dark-400">Lightning-fast transactions with minimal fees</p>
                </div>
                <div className="text-center">
                  <TrendingUp className="h-12 w-12 text-nanoo-400 mx-auto mb-4" />
                  <h3 className="text-xl font-semibold mb-2">Scalable</h3>
                  <p className="text-dark-400">Built to scale with growing network demands</p>
                </div>
              </div>
            </div>
          </section>
        </main>

        <Footer />
      </div>
    </>
  )
}