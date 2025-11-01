/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  swcMinify: true,
  env: {
    NANOOCHAIN_RPC_URL: process.env.NANOOCHAIN_RPC_URL || 'http://localhost:9332',
    NANOOCHAIN_RPC_USER: process.env.NANOOCHAIN_RPC_USER || 'nanoorpc',
    NANOOCHAIN_RPC_PASSWORD: process.env.NANOOCHAIN_RPC_PASSWORD || 'nanoopass123'
  },
  async rewrites() {
    return [
      {
        source: '/api/rpc/:path*',
        destination: 'http://localhost:9332/:path*'
      }
    ]
  }
}

module.exports = nextConfig;