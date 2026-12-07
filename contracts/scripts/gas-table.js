// Gas per operation on fresh contracts (in-process Hardhat network), for the report.
//   npx hardhat run scripts/gas-table.js            -> prints the table
//   GAS_OUT=path/to/file.json npx hardhat run ...   -> also writes JSON
// Each operation is measured on a first write (cold storage), the case that costs most.
const hre = require("hardhat");
const fs = require("fs");

const ref = (label) => hre.ethers.keccak256(hre.ethers.toUtf8Bytes(label));

async function gas(txPromise) {
  const receipt = await (await txPromise).wait();
  return Number(receipt.gasUsed);
}

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  const policy = await (await hre.ethers.getContractFactory("AccessPolicy")).deploy();
  const ledger = await (await hre.ethers.getContractFactory("AuditLedger")).deploy(deployer.address);
  await Promise.all([policy.waitForDeployment(), ledger.waitForDeployment()]);

  const now = (await hre.ethers.provider.getBlock("latest")).timestamp;
  const rows = {};
  rows.registerIdentity = await gas(policy.registerIdentity(ref("subject-1"), 2, ref("dept-CSE")));
  rows.setRolePolicy = await gas(policy.setRolePolicy(2, 1, 1));
  rows.grantAccess = await gas(policy.grantAccess(ref("subject-1"), ref("record-1"), 1, now + 86400));
  rows.revokeAccess = await gas(policy.revokeAccess(1));
  rows.checkAccess = Number(await policy.checkAccess.estimateGas(ref("subject-1"), ref("record-1"), 1, ref("dept-CSE"), 1));
  rows.commitRecord = await gas(ledger.commitRecord(ref("record-1"), 1, ref("ciphertext")));
  rows.logAccess = await gas(ledger.logAccess(ref("request-1"), ref("subject-1"), ref("record-1"), 1, 0, 0));
  rows.anchorBatch = await gas(ledger.anchorBatch(ref("root"), 20));

  console.table(rows);
  if (process.env.GAS_OUT) fs.writeFileSync(process.env.GAS_OUT, JSON.stringify(rows, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
