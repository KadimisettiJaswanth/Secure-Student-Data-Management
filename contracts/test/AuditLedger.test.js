const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("AuditLedger", function () {
  let auditLedger;
  let admin, relayer, nonRelayer;

  // Test data
  const recordRef  = ethers.keccak256(ethers.toUtf8Bytes("record-001"));
  const hash1      = ethers.keccak256(ethers.toUtf8Bytes("ciphertext-v1"));
  const hash2      = ethers.keccak256(ethers.toUtf8Bytes("ciphertext-v2"));
  const requestId  = ethers.keccak256(ethers.toUtf8Bytes("req-001"));
  const subjectRef = ethers.keccak256(ethers.toUtf8Bytes("user1-salt1"));
  const merkleRoot = ethers.keccak256(ethers.toUtf8Bytes("batch-merkle-root"));

  beforeEach(async function () {
    [admin, relayer, nonRelayer] = await ethers.getSigners();

    const AuditLedger = await ethers.getContractFactory("AuditLedger");
    auditLedger = await AuditLedger.deploy(relayer.address);
    await auditLedger.waitForDeployment();
  });

  describe("Record Commitments", function () {
    it("should commit a record hash", async function () {
      await expect(
        auditLedger.connect(relayer).commitRecord(recordRef, 1, hash1)
      ).to.emit(auditLedger, "RecordCommitted");

      // Verify stored commitment
      const [ciphertextHash, timestamp] = await auditLedger.getCommitment(recordRef, 1);
      expect(ciphertextHash).to.equal(hash1);
      expect(timestamp).to.be.gt(0);
    });

    it("should not allow overwriting an existing version", async function () {
      await auditLedger.connect(relayer).commitRecord(recordRef, 1, hash1);

      await expect(
        auditLedger.connect(relayer).commitRecord(recordRef, 1, hash2)
      ).to.be.revertedWith("Version already committed");
    });

    it("should support version history (v1 then v2)", async function () {
      await auditLedger.connect(relayer).commitRecord(recordRef, 1, hash1);
      await auditLedger.connect(relayer).commitRecord(recordRef, 2, hash2);

      const [h1] = await auditLedger.getCommitment(recordRef, 1);
      const [h2] = await auditLedger.getCommitment(recordRef, 2);

      expect(h1).to.equal(hash1);
      expect(h2).to.equal(hash2);
    });

    it("should revert getCommitment for non-existent version", async function () {
      await expect(
        auditLedger.getCommitment(recordRef, 99)
      ).to.be.revertedWith("Commitment not found");
    });
  });

  describe("Access Logging", function () {
    it("should log an access event", async function () {
      const action   = 1; // READ
      const decision = 0; // ALLOWED
      const risk     = 2; // medium risk bucket

      await expect(
        auditLedger.connect(relayer).logAccess(requestId, subjectRef, recordRef, action, decision, risk)
      ).to.emit(auditLedger, "AccessLogged");

      // The full entry is in the event; storage keeps only its hash
      const filter = auditLedger.filters.AccessLogged(requestId);
      const [event] = await auditLedger.queryFilter(filter);
      const { subjectRef: s, recordRef: r, action: a, decision: d, riskBucket: b, timestamp: t } = event.args;
      expect([s, r, a, d, b]).to.deep.equal([subjectRef, recordRef, BigInt(action), BigInt(decision), BigInt(risk)]);
      expect(t).to.be.gt(0);
      expect(await auditLedger.accessLogHashes(requestId)).to.not.equal(ethers.ZeroHash);

      expect(await auditLedger.verifyAccessLog(requestId, s, r, a, d, b, t)).to.be.true;
    });

    it("should detect an altered entry", async function () {
      await auditLedger.connect(relayer).logAccess(requestId, subjectRef, recordRef, 1, 2, 2); // a denial
      const [event] = await auditLedger.queryFilter(auditLedger.filters.AccessLogged(requestId));
      const t = event.args.timestamp;
      expect(await auditLedger.verifyAccessLog(requestId, subjectRef, recordRef, 1, 2, 2, t)).to.be.true;
      // Rewriting the denial as an allow, or moving its time, no longer matches
      expect(await auditLedger.verifyAccessLog(requestId, subjectRef, recordRef, 1, 0, 2, t)).to.be.false;
      expect(await auditLedger.verifyAccessLog(requestId, subjectRef, recordRef, 1, 2, 2, t - 3600n)).to.be.false;
      // Unknown request
      expect(await auditLedger.verifyAccessLog(ethers.ZeroHash, subjectRef, recordRef, 1, 2, 2, t)).to.be.false;
    });

    it("should not allow overwriting a logged request", async function () {
      await auditLedger.connect(relayer).logAccess(requestId, subjectRef, recordRef, 1, 0, 1);
      await expect(
        auditLedger.connect(relayer).logAccess(requestId, subjectRef, recordRef, 1, 2, 3)
      ).to.be.revertedWith("Request already logged");
    });
  });

  describe("Batch Anchoring", function () {
    it("should anchor a batch", async function () {
      const count = 100;

      await expect(
        auditLedger.connect(relayer).anchorBatch(merkleRoot, count)
      ).to.emit(auditLedger, "BatchAnchored");
      expect(await auditLedger.batchRoots(0)).to.equal(merkleRoot);
    });

    it("should prove a single batched entry with a Merkle proof", async function () {
      const leaves = ["log-a", "log-b", "log-c", "log-d"].map((s) =>
        ethers.keccak256(ethers.toUtf8Bytes(s))
      );
      const n01 = hashPair(leaves[0], leaves[1]);
      const n23 = hashPair(leaves[2], leaves[3]);
      const root = hashPair(n01, n23);

      await auditLedger.connect(relayer).anchorBatch(root, leaves.length);

      // Proof for leaf 2 = [sibling leaf 3, node(0,1)]
      expect(await auditLedger.verifyBatchEntry(0, leaves[2], [leaves[3], n01])).to.be.true;

      // A leaf that was never in the batch must fail
      const fake = ethers.keccak256(ethers.toUtf8Bytes("log-x"));
      expect(await auditLedger.verifyBatchEntry(0, fake, [leaves[3], n01])).to.be.false;
    });
  });

  describe("Access Control", function () {
    it("should reject commitRecord from non-relayer", async function () {
      await expect(
        auditLedger.connect(nonRelayer).commitRecord(recordRef, 1, hash1)
      ).to.be.reverted;
    });

    it("should reject logAccess from non-relayer", async function () {
      await expect(
        auditLedger.connect(nonRelayer).logAccess(requestId, subjectRef, recordRef, 1, 0, 1)
      ).to.be.reverted;
    });

    it("should reject anchorBatch from non-relayer", async function () {
      await expect(
        auditLedger.connect(nonRelayer).anchorBatch(merkleRoot, 50)
      ).to.be.reverted;
    });

    it("should revoke the old relayer when the relayer is replaced", async function () {
      await auditLedger.connect(admin).setRelayer(nonRelayer.address);

      await expect(
        auditLedger.connect(relayer).commitRecord(recordRef, 1, hash1)
      ).to.be.reverted;
      await expect(
        auditLedger.connect(nonRelayer).commitRecord(recordRef, 1, hash1)
      ).to.emit(auditLedger, "RecordCommitted");
    });
  });

  // OpenZeppelin MerkleProof hashes each pair in sorted order
  function hashPair(a, b) {
    const [x, y] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
    return ethers.keccak256(ethers.concat([x, y]));
  }
});
