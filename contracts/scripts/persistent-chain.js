// A local chain that keeps its state on disk (Ganache), for demos: restarting it keeps every
// identity, grant, commitment and audit entry, so nothing has to be rebuilt from the database.
//   node scripts/persistent-chain.js l1     -> port 8545, chain id 31337, data in ../chain-data/l1
//   node scripts/persistent-chain.js l2     -> port 8546, chain id 31338, data in ../chain-data/l2
// Delete the chain-data folder to start from an empty chain.
// Uses Hardhat's well-known test mnemonic, so the accounts (and the backend's relayer key) are
// the same as with `npm run node:l1`. Local development only.
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const LAYERS = { l1: { port: 8545, chainId: 31337 }, l2: { port: 8546, chainId: 31338 } };
const layer = process.argv[2];
if (!LAYERS[layer]) {
  console.error("Usage: node scripts/persistent-chain.js l1|l2");
  process.exit(1);
}
const { port, chainId } = LAYERS[layer];
const dbPath = path.resolve(__dirname, "../../chain-data", layer);
fs.mkdirSync(dbPath, { recursive: true });

console.log(`Layer ${layer.slice(1)}: persistent chain on port ${port} (chain id ${chainId}), data in ${dbPath}`);
const child = spawn(process.execPath, [
  require.resolve("ganache/dist/node/cli.js"),
  "--server.host", "127.0.0.1",
  "--server.port", String(port),
  "--chain.chainId", String(chainId),
  "--database.dbPath", dbPath,
  "--wallet.mnemonic", "test test test test test test test test test test test junk",
  "--wallet.totalAccounts", "10",
  "--wallet.defaultBalance", "10000",
  "--miner.blockGasLimit", "30000000",
  "--logging.quiet",
], { stdio: "inherit" });
child.on("exit", (code) => process.exit(code ?? 0));
