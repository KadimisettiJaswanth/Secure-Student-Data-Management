const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  console.log("Deploying AuditLedger to L2...");

  const [deployer] = await hre.ethers.getSigners();
  console.log("Deployer:", deployer.address);
  console.log("Relayer:  ", deployer.address, "(deployer acts as initial relayer)");

  // Deploy contract with deployer as relayer
  const AuditLedger = await hre.ethers.getContractFactory("AuditLedger");
  const auditLedger = await AuditLedger.deploy(deployer.address);
  await auditLedger.waitForDeployment();

  const contractAddress = await auditLedger.getAddress();
  console.log("AuditLedger deployed to:", contractAddress);

  // ----------------------------------------------------------------
  // Save address + ABI
  // ----------------------------------------------------------------
  const abiDir = path.resolve(__dirname, "../../backend/chain/abi");
  fs.mkdirSync(abiDir, { recursive: true });

  const artifact = await hre.artifacts.readArtifact("AuditLedger");
  const output = {
    address: contractAddress,
    abi: artifact.abi,
    network: hre.network.name,
    chainId: (await hre.ethers.provider.getNetwork()).chainId.toString(),
    deployedAt: new Date().toISOString(),
  };

  const outputPath = path.join(abiDir, "AuditLedger.json");
  fs.writeFileSync(outputPath, JSON.stringify(output, null, 2));
  console.log(`\nABI + address saved to: ${outputPath}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
