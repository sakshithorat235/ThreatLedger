// Compiles ThreatLedgerAnchor.sol with solc-js and writes the ABI + bytecode
// to backend/lib/anchor-artifact.json, so nodes only need `ethers` at runtime.
const fs = require('fs');
const path = require('path');
const solc = require('solc');

const source = fs.readFileSync(path.join(__dirname, 'ThreatLedgerAnchor.sol'), 'utf8');
const input = {
  language: 'Solidity',
  sources: { 'ThreatLedgerAnchor.sol': { content: source } },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: 'paris',
    outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === 'error');
for (const e of output.errors || []) console[e.severity === 'error' ? 'error' : 'warn'](e.formattedMessage);
if (errors.length) process.exit(1);

const contract = output.contracts['ThreatLedgerAnchor.sol'].ThreatLedgerAnchor;
const artifact = {
  contractName: 'ThreatLedgerAnchor',
  compiler: `solc ${solc.version()}`,
  abi: contract.abi,
  bytecode: `0x${contract.evm.bytecode.object}`,
};
const out = path.join(__dirname, '..', 'backend', 'lib', 'anchor-artifact.json');
fs.writeFileSync(out, `${JSON.stringify(artifact, null, 2)}\n`);
console.log(`Wrote ${out} (${artifact.bytecode.length / 2 - 1} bytes of bytecode)`);
