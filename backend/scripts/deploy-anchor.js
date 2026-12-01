// Deploys ThreatLedgerAnchor once, before any node starts, so the three
// nodes never race to deploy. On a fresh local chain (Anvil/Hardhat, chainId
// 31337) the deployer is dev account #0 at nonce 0, so the address is always
// 0x5FbDB2315678afecb367f032d93F642f64180aa3 — the default ANCHOR_CONTRACT.
//
//   npm run chain:deploy                       (from the repo root)
//   ANCHOR_RPC_URL=... DEPLOYER_PRIVATE_KEY=0x... node scripts/deploy-anchor.js   (real chains)
const path = require('path');
const { ethers } = require('ethers');
const artifact = require(path.join(__dirname, '..', 'lib', 'anchor-artifact.json'));

const RPC = process.env.ANCHOR_RPC_URL || 'http://127.0.0.1:8545';
// Publicly known Anvil/Hardhat dev key #0 — only ever used on chainId 31337.
const DEV_KEY_0 = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

async function waitForRpc(provider, attempts = 30) {
  for (let i = 0; i < attempts; i++) {
    try {
      return await provider.getNetwork();
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error(`No EVM RPC reachable at ${RPC}`);
}

async function main() {
  const provider = new ethers.JsonRpcProvider(RPC, undefined, { staticNetwork: false });
  const network = await waitForRpc(provider);
  const chainId = Number(network.chainId);
  let key = process.env.DEPLOYER_PRIVATE_KEY;
  if (!key) {
    if (chainId !== 31337) throw new Error('Set DEPLOYER_PRIVATE_KEY to deploy on a non-local chain.');
    key = DEV_KEY_0;
  }
  const wallet = new ethers.Wallet(key, provider);
  const expected = ethers.getCreateAddress({ from: wallet.address, nonce: 0 });

  // Idempotent: if the deterministic address already has code, reuse it.
  if (chainId === 31337 && (await provider.getCode(expected)) !== '0x') {
    console.log(`ThreatLedgerAnchor already deployed at ${expected} (chain ${chainId})`);
    return;
  }
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, wallet);
  const contract = await factory.deploy();
  await contract.waitForDeployment();
  console.log(`ThreatLedgerAnchor deployed at ${await contract.getAddress()} (chain ${chainId})`);
  console.log(`Set ANCHOR_CONTRACT=${await contract.getAddress()} on every node.`);
}

main().catch((err) => {
  console.error(`✖ ${err.message}`);
  process.exit(1);
});
