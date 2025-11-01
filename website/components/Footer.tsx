export default function Footer() {
  return (
    <footer className="bg-dark-800 border-t border-dark-700 py-8">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8">
          <div className="col-span-1 md:col-span-2">
            <h3 className="text-lg font-semibold text-gradient mb-4">Nanoo.space</h3>
            <p className="text-dark-400 mb-4">
              The official platform for Nanoochain - a next-generation blockchain network
              focused on efficiency, security, and decentralization.
            </p>
          </div>
          
          <div>
            <h4 className="text-sm font-semibold text-white uppercase tracking-wider mb-4">
              Platform
            </h4>
            <ul className="space-y-2">
              <li><a href="/explorer" className="text-dark-400 hover:text-nanoo-400">Block Explorer</a></li>
              <li><a href="/wallet" className="text-dark-400 hover:text-nanoo-400">Web Wallet</a></li>
              <li><a href="/pool" className="text-dark-400 hover:text-nanoo-400">Mining Pool</a></li>
            </ul>
          </div>
          
          <div>
            <h4 className="text-sm font-semibold text-white uppercase tracking-wider mb-4">
              Resources
            </h4>
            <ul className="space-y-2">
              <li><a href="/docs" className="text-dark-400 hover:text-nanoo-400">Documentation</a></li>
              <li><a href="/api" className="text-dark-400 hover:text-nanoo-400">API</a></li>
              <li><a href="https://github.com/nanoochain/nanoochain" className="text-dark-400 hover:text-nanoo-400">GitHub</a></li>
            </ul>
          </div>
        </div>
        
        <div className="mt-8 pt-8 border-t border-dark-700">
          <p className="text-center text-dark-400">
            © 2025 Nanoochain. All rights reserved.
          </p>
        </div>
      </div>
    </footer>
  )
}