const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

describe("AccessPolicy", function () {
  let accessPolicy;
  let admin, registrar, unauthorizedUser;

  // Role constants
  const ROLE_STUDENT  = 1;
  const ROLE_FACULTY  = 2;
  const ROLE_ADVISOR  = 3;
  const ROLE_ADMIN    = 4;

  // Record types
  const RECORD_MARKS      = 1;
  const RECORD_ATTENDANCE = 2;
  const RECORD_PERSONAL   = 3;

  // Action bitmasks
  const ACTION_READ  = 1;
  const ACTION_WRITE = 2;
  const ACTION_SHARE = 4;

  // Reason codes
  const REASON_ALLOWED            = 0;
  const REASON_NO_PERMISSION      = 1;
  const REASON_WRONG_DEPARTMENT   = 2;
  const REASON_EXPIRED            = 3;
  const REASON_REVOKED            = 4;
  const REASON_IDENTITY_NOT_FOUND = 5;

  // Test data
  const deptCS    = ethers.keccak256(ethers.toUtf8Bytes("CS"));
  const deptMath  = ethers.keccak256(ethers.toUtf8Bytes("MATH"));
  const subject1  = ethers.keccak256(ethers.toUtf8Bytes("user1-salt1"));
  const record1   = ethers.keccak256(ethers.toUtf8Bytes("record-001"));

  beforeEach(async function () {
    [admin, registrar, unauthorizedUser] = await ethers.getSigners();

    const AccessPolicy = await ethers.getContractFactory("AccessPolicy");
    accessPolicy = await AccessPolicy.deploy();
    await accessPolicy.waitForDeployment();

    // Grant registrar role
    const REGISTRAR_ROLE = await accessPolicy.REGISTRAR_ROLE();
    await accessPolicy.grantRole(REGISTRAR_ROLE, registrar.address);
  });

  describe("Identity Registration", function () {
    it("should register an identity", async function () {
      await expect(
        accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS)
      ).to.emit(accessPolicy, "IdentityRegistered")
        .withArgs(subject1, ROLE_FACULTY, deptCS);

      const identity = await accessPolicy.identities(subject1);
      expect(identity.role).to.equal(ROLE_FACULTY);
      expect(identity.deptHash).to.equal(deptCS);
      expect(identity.exists).to.be.true;
    });

    it("should reject registration from unauthorized caller", async function () {
      await expect(
        accessPolicy.connect(unauthorizedUser).registerIdentity(subject1, ROLE_STUDENT, deptCS)
      ).to.be.reverted;
    });
  });

  describe("Role Policy", function () {
    it("should set a role policy", async function () {
      await expect(
        accessPolicy.setRolePolicy(ROLE_FACULTY, RECORD_MARKS, ACTION_READ)
      ).to.emit(accessPolicy, "PolicyChanged")
        .withArgs(ROLE_FACULTY, RECORD_MARKS, ACTION_READ, false);

      const allowedActions = await accessPolicy.rolePolicies(ROLE_FACULTY, RECORD_MARKS);
      expect(allowedActions).to.equal(ACTION_READ);
    });

    it("should reject policy changes from non-admin", async function () {
      await expect(
        accessPolicy.connect(unauthorizedUser).setRolePolicy(ROLE_FACULTY, RECORD_MARKS, ACTION_READ)
      ).to.be.reverted;
    });
  });

  describe("Attribute Rules", function () {
    it("should set an attribute rule requiring same department", async function () {
      await expect(
        accessPolicy.setAttributeRule(ROLE_FACULTY, RECORD_MARKS, true)
      ).to.emit(accessPolicy, "PolicyChanged");

      const rule = await accessPolicy.attributeRules(ROLE_FACULTY, RECORD_MARKS);
      expect(rule.requireSameDept).to.be.true;
      expect(rule.exists).to.be.true;
    });

    it("should reject attribute rule changes from non-admin", async function () {
      await expect(
        accessPolicy.connect(unauthorizedUser).setAttributeRule(ROLE_FACULTY, RECORD_MARKS, true)
      ).to.be.reverted;
    });
  });

  describe("Explicit Grants", function () {
    it("should grant and check access", async function () {
      // Register identity
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);

      // Grant access with 1 hour expiry
      const futureTime = (await time.latest()) + 3600;
      await expect(
        accessPolicy.grantAccess(subject1, record1, ACTION_READ, futureTime)
      ).to.emit(accessPolicy, "AccessGranted");

      // Check access - should pass via explicit grant
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.true;
      expect(reasonCode).to.equal(REASON_ALLOWED);
    });

    it("should cost less gas than the base paper's grant (82,933)", async function () {
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);
      const futureTime = (await time.latest()) + 3600;
      const receipt = await (await accessPolicy.grantAccess(subject1, record1, ACTION_READ, futureTime)).wait();
      expect(receipt.gasUsed).to.be.lessThan(82933n);

      // Who and which record are in the event, and the grant is stored in one slot
      const event = accessPolicy.interface.parseLog(receipt.logs[0]);
      expect([event.args.subjectRef, event.args.recordRef]).to.deep.equal([subject1, record1]);
      const grant = await accessPolicy.grants(event.args.grantId);
      expect([grant.expiresAt, grant.actions, grant.revoked, grant.exists])
        .to.deep.equal([BigInt(futureTime), BigInt(ACTION_READ), false, true]);
    });

    it("should revoke access", async function () {
      // Register and grant
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);
      const futureTime = (await time.latest()) + 3600;
      const tx = await accessPolicy.grantAccess(subject1, record1, ACTION_READ, futureTime);
      const receipt = await tx.wait();

      // Get grantId from event
      const event = receipt.logs.find(
        (log) => accessPolicy.interface.parseLog(log)?.name === "AccessGranted"
      );
      const grantId = accessPolicy.interface.parseLog(event).args.grantId;

      // Revoke
      await expect(accessPolicy.revokeAccess(grantId))
        .to.emit(accessPolicy, "AccessRevoked")
        .withArgs(grantId);

      // Check access - grant is revoked and no role policy is set, so denied as REVOKED
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_REVOKED);
    });
  });

  describe("Access Check - Role Policy + Attribute Rules", function () {
    beforeEach(async function () {
      // Register faculty in CS department
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);

      // Faculty can READ marks
      await accessPolicy.setRolePolicy(ROLE_FACULTY, RECORD_MARKS, ACTION_READ);

      // Require same department for faculty reading marks
      await accessPolicy.setAttributeRule(ROLE_FACULTY, RECORD_MARKS, true);
    });

    it("should allow access when role policy matches and same department", async function () {
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.true;
      expect(reasonCode).to.equal(REASON_ALLOWED);
    });

    it("should deny access when different department", async function () {
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptMath, ACTION_READ
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_WRONG_DEPARTMENT);
    });

    it("should use the department registered on-chain, not one supplied by the caller", async function () {
      // Subject is registered in CS; a MATH record is denied no matter what the caller claims
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptMath, ACTION_READ
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_WRONG_DEPARTMENT);
    });

    it("should deny access when action not permitted by policy", async function () {
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_WRITE
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_NO_PERMISSION);
    });

    it("should return identity not found for unknown subject", async function () {
      const unknownSubject = ethers.keccak256(ethers.toUtf8Bytes("unknown-salt"));
      const [allowed, reasonCode] = await accessPolicy.checkAccess(
        unknownSubject, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_IDENTITY_NOT_FOUND);
    });
  });

  describe("Expired Access", function () {
    it("should deny access when grant has expired", async function () {
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);

      // Grant access expiring in 60 seconds
      const now = await time.latest();
      const expiresAt = now + 60;
      await accessPolicy.grantAccess(subject1, record1, ACTION_READ, expiresAt);

      // Should be allowed now
      let [allowed] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.true;

      // Advance time past expiry
      await time.increase(120);

      // Should be denied now (falls through to role policy which has none set)
      let reasonCode;
      [allowed, reasonCode] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_EXPIRED);
    });

    it("should report REVOKED, not WRONG_DEPARTMENT, when a cross-department grant is revoked", async function () {
      // Faculty in CS can read marks by role, but only in CS; a grant let them read a MATH record
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);
      await accessPolicy.setRolePolicy(ROLE_FACULTY, RECORD_MARKS, ACTION_READ);
      await accessPolicy.setAttributeRule(ROLE_FACULTY, RECORD_MARKS, true);
      await accessPolicy.grantAccess(subject1, record1, ACTION_READ, 0);
      let [allowed] = await accessPolicy.checkAccess(subject1, record1, RECORD_MARKS, deptMath, ACTION_READ);
      expect(allowed).to.be.true;

      const grantId = await accessPolicy.activeGrantId(subject1, record1);
      await accessPolicy.revokeAccess(grantId);
      let reasonCode;
      [allowed, reasonCode] = await accessPolicy.checkAccess(subject1, record1, RECORD_MARKS, deptMath, ACTION_READ);
      expect(allowed).to.be.false;
      expect(reasonCode).to.equal(REASON_REVOKED);
    });

    it("should use the newest grant when a grant is re-issued", async function () {
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);
      const now = await time.latest();
      await accessPolicy.grantAccess(subject1, record1, ACTION_READ, now + 60);
      await time.increase(120);

      // Old grant expired; issue a fresh one
      await accessPolicy.grantAccess(subject1, record1, ACTION_READ, 0);
      const [allowed] = await accessPolicy.checkAccess(
        subject1, record1, RECORD_MARKS, deptCS, ACTION_READ
      );
      expect(allowed).to.be.true;
    });
  });

  describe("Unauthorized Admin Calls", function () {
    it("should revert grantAccess from non-admin", async function () {
      await expect(
        accessPolicy.connect(unauthorizedUser).grantAccess(subject1, record1, ACTION_READ, 0)
      ).to.be.reverted;
    });

    it("should revert revokeAccess from non-admin", async function () {
      // Create a grant first
      await accessPolicy.connect(registrar).registerIdentity(subject1, ROLE_FACULTY, deptCS);
      await accessPolicy.grantAccess(subject1, record1, ACTION_READ, 0);

      await expect(
        accessPolicy.connect(unauthorizedUser).revokeAccess(1)
      ).to.be.reverted;
    });
  });
});
