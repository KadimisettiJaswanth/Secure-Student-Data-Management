const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  console.log("Deploying AccessPolicy to L1...");

  const [deployer] = await hre.ethers.getSigners();
  console.log("Deployer:", deployer.address);

  // Deploy contract
  const AccessPolicy = await hre.ethers.getContractFactory("AccessPolicy");
  const accessPolicy = await AccessPolicy.deploy();
  await accessPolicy.waitForDeployment();

  const contractAddress = await accessPolicy.getAddress();
  console.log("AccessPolicy deployed to:", contractAddress);

  // ----------------------------------------------------------------
  // Set up default role policies
  // ----------------------------------------------------------------
  // Role constants (the backend must use the same numbering)
  const ROLE_STUDENT   = 1;
  const ROLE_FACULTY   = 2;
  const ROLE_ADVISOR   = 3;
  const ROLE_ADMIN     = 4;
  const ROLE_EXAM_CELL = 5;

  // Record types
  const RECORD_MARKS      = 1;
  const RECORD_ATTENDANCE = 2;
  const RECORD_PERSONAL   = 3;

  // Action bitmasks
  const ACTION_READ  = 1;
  const ACTION_WRITE = 2;
  const ACTION_SHARE = 4;
  const ACTION_ALL   = ACTION_READ | ACTION_WRITE | ACTION_SHARE; // 7

  console.log("\nSetting default role policies...");

  // Faculty can READ marks
  await accessPolicy.setRolePolicy(ROLE_FACULTY, RECORD_MARKS, ACTION_READ);
  console.log("  Faculty -> Marks: READ");

  // ...but only for students in their own department (ABAC)
  await accessPolicy.setAttributeRule(ROLE_FACULTY, RECORD_MARKS, true);
  console.log("  Faculty -> Marks: same department only");

  // Advisor can READ attendance + personal
  await accessPolicy.setRolePolicy(ROLE_ADVISOR, RECORD_ATTENDANCE, ACTION_READ);
  console.log("  Advisor -> Attendance: READ");
  await accessPolicy.setRolePolicy(ROLE_ADVISOR, RECORD_PERSONAL, ACTION_READ);
  console.log("  Advisor -> Personal: READ");

  // Admin has all permissions on all record types
  await accessPolicy.setRolePolicy(ROLE_ADMIN, RECORD_MARKS, ACTION_ALL);
  console.log("  Admin -> Marks: ALL");
  await accessPolicy.setRolePolicy(ROLE_ADMIN, RECORD_ATTENDANCE, ACTION_ALL);
  console.log("  Admin -> Attendance: ALL");
  await accessPolicy.setRolePolicy(ROLE_ADMIN, RECORD_PERSONAL, ACTION_ALL);
  console.log("  Admin -> Personal: ALL");

  // Exam cell can READ + WRITE marks and attendance
  await accessPolicy.setRolePolicy(ROLE_EXAM_CELL, RECORD_MARKS, ACTION_READ | ACTION_WRITE);
  console.log("  Exam cell -> Marks: READ, WRITE");
  await accessPolicy.setRolePolicy(ROLE_EXAM_CELL, RECORD_ATTENDANCE, ACTION_READ | ACTION_WRITE);
  console.log("  Exam cell -> Attendance: READ, WRITE");

  // Students get no role-wide policy: a role policy would let any student read
  // every student's records. Instead, the backend issues an explicit grant to the
  // owning student when a record is uploaded.

  console.log("\nDefault policies configured.");

  // ----------------------------------------------------------------
  // Save address + ABI
  // ----------------------------------------------------------------
  const abiDir = path.resolve(__dirname, "../../backend/chain/abi");
  fs.mkdirSync(abiDir, { recursive: true });

  const artifact = await hre.artifacts.readArtifact("AccessPolicy");
  const output = {
    address: contractAddress,
    abi: artifact.abi,
    network: hre.network.name,
    chainId: (await hre.ethers.provider.getNetwork()).chainId.toString(),
    deployedAt: new Date().toISOString(),
  };

  const outputPath = path.join(abiDir, "AccessPolicy.json");
  fs.writeFileSync(outputPath, JSON.stringify(output, null, 2));
  console.log(`\nABI + address saved to: ${outputPath}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
