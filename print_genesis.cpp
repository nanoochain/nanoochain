#include <iostream>
#include <kernel/chainparams.h>

int main() {
    auto params = CChainParams::Main();
    std::cout << "Genesis Hash: " << params->GetConsensus().hashGenesisBlock.ToString() << std::endl;
    return 0;
}