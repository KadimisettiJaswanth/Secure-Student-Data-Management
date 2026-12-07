// Deploy only if the contract saved in backend/chain/abi is not on this chain yet.
// On a persistent chain this keeps the existing contract (and all its data) across restarts.
//   npx hardhat run scripts/deploy-if-needed.js --network l1   (or l2)
const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

const CONTRACTS = {
  l1: { abi: "AccessPolicy.json", script: "./deploy-l1.js" },
  l2: { abi: "AuditLedger.json", script: "./deploy-l2.js" },
};

async function main() {
  const target = CONTRACTS[hre.network.name];
  if (!target) throw new Error(`Run with --network l1 or --network l2 (got ${hre.network.name})`);

  const abiPath = path.resolve(__dirname, "../../backend/chain/abi", target.abi);
  if (fs.existsSync(abiPath)) {
    const saved = JSON.parse(fs.readFileSync(abiPath, "utf8"));
    const chainId = (await hre.ethers.provider.getNetwork()).chainId.toString();
    const code = await hre.ethers.provider.getCode(saved.address);
    const name = target.abi.replace(".json", "");
    const current = (await hre.artifacts.readArtifact(name)).deployedBytecode;
    if (code !== "0x" && saved.chainId === chainId) {
      if (code === current) {
        console.log(`${name} already deployed at ${saved.address}; keeping it.`);
        return;
      }
      console.log(`${name} at ${saved.address} runs older contract code; deploying the new version.`);
      console.log("(The backend's sync step copies identities, grants and record hashes onto it.)");
    }
  }
  require(target.script); // deploys and saves the new address + ABI
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
