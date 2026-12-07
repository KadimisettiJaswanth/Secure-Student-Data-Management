// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/**
 * @title AuditLedger
 * @notice Layer 2 contract for the audit trail.
 *         Stores record-hash commitments, access logs, and batch anchors.
 *         Only a designated relayer may write; anyone may read.
 */
contract AuditLedger is AccessControl {
    // ----------------------------------------------------------------
    // Roles
    // ----------------------------------------------------------------
    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");

    // ----------------------------------------------------------------
    // Data structures
    // ----------------------------------------------------------------
    /// @dev 2 storage slots; a timestamp of 0 means "not committed".
    struct Commitment {
        bytes32 ciphertextHash;
        uint64  timestamp;
    }

    // ----------------------------------------------------------------
    // State
    // ----------------------------------------------------------------

    /// @dev recordRef => version => Commitment
    mapping(bytes32 => mapping(uint256 => Commitment)) public commitments;

    /// @dev requestId => keccak256 of the logged entry (one storage slot per entry).
    ///      The entry itself is in the AccessLogged event; verifyAccessLog checks an entry
    ///      against this hash, so neither the event nor the off-chain copy can be altered.
    mapping(bytes32 => bytes32) public accessLogHashes;

    /// @dev Auto-incrementing batch ID
    uint256 public nextBatchId;

    /// @dev batchId => Merkle root, so a single batched entry can be proven later
    mapping(uint256 => bytes32) public batchRoots;

    /// @dev The address currently holding RELAYER_ROLE
    address public relayer;

    // ----------------------------------------------------------------
    // Events
    // ----------------------------------------------------------------
    event RecordCommitted(bytes32 indexed recordRef, uint256 indexed version, bytes32 ciphertextHash, uint256 timestamp);
    event AccessLogged(bytes32 indexed requestId, bytes32 indexed subjectRef, bytes32 indexed recordRef, uint8 action, uint8 decision, uint8 riskBucket, uint64 timestamp);
    event BatchAnchored(uint256 indexed batchId, bytes32 merkleRoot, uint256 count, uint256 timestamp);

    // ----------------------------------------------------------------
    // Constructor
    // ----------------------------------------------------------------

    /**
     * @param initialRelayer The initial relayer address allowed to write.
     */
    constructor(address initialRelayer) {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(RELAYER_ROLE, initialRelayer);
        relayer = initialRelayer;
    }

    // ----------------------------------------------------------------
    // Relayer management
    // ----------------------------------------------------------------

    /**
     * @notice Replace the relayer. The old relayer loses write access.
     * @param newRelayer The new relayer address
     */
    function setRelayer(address newRelayer) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _revokeRole(RELAYER_ROLE, relayer);
        _grantRole(RELAYER_ROLE, newRelayer);
        relayer = newRelayer;
    }

    // ----------------------------------------------------------------
    // Record commitments
    // ----------------------------------------------------------------

    /**
     * @notice Store a hash commitment for a record version.
     *         Append-only: existing versions cannot be overwritten.
     * @param recordRef      The record reference
     * @param version        The version number
     * @param ciphertextHash The hash of the encrypted record data
     */
    function commitRecord(
        bytes32 recordRef,
        uint256 version,
        bytes32 ciphertextHash
    ) external onlyRole(RELAYER_ROLE) {
        require(commitments[recordRef][version].timestamp == 0, "Version already committed");

        commitments[recordRef][version] = Commitment({
            ciphertextHash: ciphertextHash,
            timestamp:      uint64(block.timestamp)
        });

        emit RecordCommitted(recordRef, version, ciphertextHash, block.timestamp);
    }

    /**
     * @notice Get a commitment for a record version.
     * @param recordRef The record reference
     * @param version   The version number
     * @return ciphertextHash The stored ciphertext hash
     * @return timestamp      When it was committed
     */
    function getCommitment(
        bytes32 recordRef,
        uint256 version
    ) external view returns (bytes32 ciphertextHash, uint256 timestamp) {
        Commitment memory c = commitments[recordRef][version];
        require(c.timestamp != 0, "Commitment not found");
        return (c.ciphertextHash, c.timestamp);
    }

    // ----------------------------------------------------------------
    // Access logging
    // ----------------------------------------------------------------

    /**
     * @notice Log an access event.
     * @param requestId  Unique request identifier
     * @param subjectRef Subject who accessed
     * @param recordRef  Record that was accessed
     * @param action     Action performed
     * @param decision   Decision result
     * @param riskBucket Risk classification bucket
     */
    function logAccess(
        bytes32 requestId,
        bytes32 subjectRef,
        bytes32 recordRef,
        uint8   action,
        uint8   decision,
        uint8   riskBucket
    ) external onlyRole(RELAYER_ROLE) {
        require(accessLogHashes[requestId] == bytes32(0), "Request already logged");
        uint64 timestamp = uint64(block.timestamp);
        accessLogHashes[requestId] = _entryHash(subjectRef, recordRef, action, decision, riskBucket, timestamp);
        emit AccessLogged(requestId, subjectRef, recordRef, action, decision, riskBucket, timestamp);
    }

    /**
     * @notice Check an access entry (e.g. from the AccessLogged event or the backend's
     *         database) against what was logged on-chain.
     */
    function verifyAccessLog(
        bytes32 requestId,
        bytes32 subjectRef,
        bytes32 recordRef,
        uint8   action,
        uint8   decision,
        uint8   riskBucket,
        uint64  timestamp
    ) external view returns (bool) {
        bytes32 stored = accessLogHashes[requestId];
        return stored != bytes32(0)
            && stored == _entryHash(subjectRef, recordRef, action, decision, riskBucket, timestamp);
    }

    function _entryHash(
        bytes32 subjectRef,
        bytes32 recordRef,
        uint8   action,
        uint8   decision,
        uint8   riskBucket,
        uint64  timestamp
    ) private pure returns (bytes32) {
        return keccak256(abi.encode(subjectRef, recordRef, action, decision, riskBucket, timestamp));
    }

    // ----------------------------------------------------------------
    // Batch anchoring
    // ----------------------------------------------------------------

    /**
     * @notice Anchor a batch of off-chain records for gas savings.
     * @param merkleRoot The Merkle root of the batch
     * @param count      Number of records in the batch
     */
    function anchorBatch(
        bytes32 merkleRoot,
        uint256 count
    ) external onlyRole(RELAYER_ROLE) {
        uint256 batchId = nextBatchId++;
        batchRoots[batchId] = merkleRoot;
        emit BatchAnchored(batchId, merkleRoot, count, block.timestamp);
    }

    /**
     * @notice Prove that one entry belongs to an anchored batch.
     * @param batchId The batch the entry was anchored in
     * @param leaf    keccak256 of the entry
     * @param proof   Sibling hashes from the leaf up to the root (sorted-pair hashing)
     */
    function verifyBatchEntry(
        uint256 batchId,
        bytes32 leaf,
        bytes32[] calldata proof
    ) external view returns (bool) {
        bytes32 root = batchRoots[batchId];
        require(root != bytes32(0), "Batch not found");
        return MerkleProof.verifyCalldata(proof, root, leaf);
    }
}
