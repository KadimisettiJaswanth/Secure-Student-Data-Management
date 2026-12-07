// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title AccessPolicy
 * @notice Layer 1 contract for the access-control policy engine.
 *         Manages identity registration, role-based policies, attribute rules,
 *         explicit time-limited grants, and composite access checks.
 */
contract AccessPolicy is AccessControl {
    // ----------------------------------------------------------------
    // Roles
    // ----------------------------------------------------------------
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    // ----------------------------------------------------------------
    // Reason codes returned by checkAccess
    // ----------------------------------------------------------------
    uint8 public constant REASON_ALLOWED            = 0;
    uint8 public constant REASON_NO_PERMISSION      = 1;
    uint8 public constant REASON_WRONG_DEPARTMENT   = 2;
    uint8 public constant REASON_EXPIRED            = 3;
    uint8 public constant REASON_REVOKED            = 4;
    uint8 public constant REASON_IDENTITY_NOT_FOUND = 5;

    // Action bit-flags
    uint8 public constant ACTION_READ  = 1; // 0b001
    uint8 public constant ACTION_WRITE = 2; // 0b010
    uint8 public constant ACTION_SHARE = 4; // 0b100

    // ----------------------------------------------------------------
    // Data structures
    // ----------------------------------------------------------------
    // Field order matters: small fields share one 32-byte storage slot, and every slot
    // written costs ~20k gas. Identity = 2 slots, Grant = 1 slot.
    struct Identity {
        bytes32 deptHash;
        uint8   role;
        bool    exists;
    }

    /// @dev Only what checkAccess needs. Who and which record live in the AccessGranted
    ///      event (indexed), and activeGrantId maps (subject, record) to the grant.
    struct Grant {
        uint64  expiresAt;   // 0 = never
        uint8   actions;
        bool    revoked;
        bool    exists;
    }

    struct AttributeRule {
        bool requireSameDept;
        bool exists;
    }

    // ----------------------------------------------------------------
    // State
    // ----------------------------------------------------------------

    /// @dev subjectRef => Identity
    mapping(bytes32 => Identity) public identities;

    /// @dev role => recordType => allowedActions bitmask
    mapping(uint8 => mapping(uint8 => uint8)) public rolePolicies;

    /// @dev role => recordType => AttributeRule
    mapping(uint8 => mapping(uint8 => AttributeRule)) public attributeRules;

    /// @dev grantId => Grant
    mapping(uint256 => Grant) public grants;

    /// @dev Auto-incrementing grant ID counter (starts at 1 so 0 means "no grant")
    uint256 public nextGrantId = 1;

    /// @dev subjectRef => recordRef => current grantId. A newer grant replaces
    ///      the older one, so checkAccess is a single lookup with no loops.
    mapping(bytes32 => mapping(bytes32 => uint256)) public activeGrantId;

    // ----------------------------------------------------------------
    // Events
    // ----------------------------------------------------------------
    event IdentityRegistered(bytes32 indexed subjectRef, uint8 role, bytes32 deptHash);
    event AccessGranted(uint256 indexed grantId, bytes32 indexed subjectRef, bytes32 indexed recordRef, uint8 actions, uint64 expiresAt);
    event AccessRevoked(uint256 indexed grantId);
    event PolicyChanged(uint8 indexed role, uint8 indexed recordType, uint8 allowedActions, bool requireSameDept);

    // ----------------------------------------------------------------
    // Constructor
    // ----------------------------------------------------------------
    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(REGISTRAR_ROLE, msg.sender);
    }

    // ----------------------------------------------------------------
    // Identity management
    // ----------------------------------------------------------------

    /**
     * @notice Register or update an identity.
     * @param subjectRef  keccak256(userId + salt) computed off-chain
     * @param role        Numeric role identifier
     * @param deptHash    Hash of the department
     */
    function registerIdentity(
        bytes32 subjectRef,
        uint8   role,
        bytes32 deptHash
    ) external onlyRole(REGISTRAR_ROLE) {
        identities[subjectRef] = Identity({
            deptHash: deptHash,
            role:     role,
            exists:   true
        });
        emit IdentityRegistered(subjectRef, role, deptHash);
    }

    // ----------------------------------------------------------------
    // Policy management
    // ----------------------------------------------------------------

    /**
     * @notice Set the action bitmask for a (role, recordType) pair.
     * @param role            Numeric role identifier
     * @param recordType      Numeric record-type identifier
     * @param allowedActions  Bitmask of ACTION_READ | ACTION_WRITE | ACTION_SHARE
     */
    function setRolePolicy(
        uint8 role,
        uint8 recordType,
        uint8 allowedActions
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        rolePolicies[role][recordType] = allowedActions;

        // Preserve existing attribute rule (or default)
        AttributeRule memory ar = attributeRules[role][recordType];
        emit PolicyChanged(role, recordType, allowedActions, ar.requireSameDept);
    }

    /**
     * @notice Set an attribute rule for a (role, recordType) pair.
     * @param role            Numeric role identifier
     * @param recordType      Numeric record-type identifier
     * @param requireSameDept Whether the subject must be in the same department
     */
    function setAttributeRule(
        uint8 role,
        uint8 recordType,
        bool  requireSameDept
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        attributeRules[role][recordType] = AttributeRule({
            requireSameDept: requireSameDept,
            exists:          true
        });

        uint8 actions = rolePolicies[role][recordType];
        emit PolicyChanged(role, recordType, actions, requireSameDept);
    }

    // ----------------------------------------------------------------
    // Explicit grants
    // ----------------------------------------------------------------

    /**
     * @notice Grant time-limited access to a specific record.
     * @param subjectRef  The subject reference
     * @param recordRef   The record reference
     * @param actions     Bitmask of allowed actions
     * @param expiresAt   Unix timestamp when the grant expires (0 = never)
     * @return grantId    The unique ID assigned to this grant
     */
    function grantAccess(
        bytes32 subjectRef,
        bytes32 recordRef,
        uint8   actions,
        uint64  expiresAt
    ) external onlyRole(DEFAULT_ADMIN_ROLE) returns (uint256 grantId) {
        grantId = nextGrantId++;
        grants[grantId] = Grant({
            expiresAt: expiresAt,
            actions:   actions,
            revoked:   false,
            exists:    true
        });
        activeGrantId[subjectRef][recordRef] = grantId;

        emit AccessGranted(grantId, subjectRef, recordRef, actions, expiresAt);
    }

    /**
     * @notice Revoke a previously issued grant.
     * @param grantId The grant to revoke
     */
    function revokeAccess(uint256 grantId) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Grant storage g = grants[grantId];
        require(g.exists, "Grant does not exist");
        require(!g.revoked, "Grant already revoked");

        g.revoked = true;
        emit AccessRevoked(grantId);
    }

    // ----------------------------------------------------------------
    // Access check (view)
    // ----------------------------------------------------------------

    /**
     * @notice Composite access check.
     *         1. Check the active explicit grant (non-expired, non-revoked).
     *         2. Fall back to role policy + attribute rules.
     *         If the role policy also denies, the reason reflects why the grant
     *         failed (REVOKED / EXPIRED), otherwise NO_PERMISSION.
     *         The subject's department comes from its registered identity, never
     *         from the caller, so the ABAC rule cannot be bypassed by the caller.
     * @param recordDeptHash Hash of the department of the student who owns the record
     * @return allowed    Whether access is permitted
     * @return reasonCode The reason code
     */
    function checkAccess(
        bytes32 subjectRef,
        bytes32 recordRef,
        uint8   recordType,
        bytes32 recordDeptHash,
        uint8   action
    ) external view returns (bool allowed, uint8 reasonCode) {
        // 0. Identity must exist
        Identity memory id_ = identities[subjectRef];
        if (!id_.exists) {
            return (false, REASON_IDENTITY_NOT_FOUND);
        }

        // 1. Check the active explicit grant
        uint8 denyReason = REASON_NO_PERMISSION;
        uint256 grantId = activeGrantId[subjectRef][recordRef];
        if (grantId != 0) {
            Grant storage g = grants[grantId];
            if (g.revoked) {
                denyReason = REASON_REVOKED;
            } else if (g.expiresAt != 0 && block.timestamp > g.expiresAt) {
                denyReason = REASON_EXPIRED;
            } else if ((g.actions & action) == action) {
                return (true, REASON_ALLOWED);
            }
        }

        // 2. Role-based policy
        uint8 allowedActions = rolePolicies[id_.role][recordType];
        if ((allowedActions & action) != action) {
            return (false, denyReason);
        }

        // 3. Attribute rules
        AttributeRule memory ar = attributeRules[id_.role][recordType];
        if (ar.exists && ar.requireSameDept) {
            if (id_.deptHash != recordDeptHash) {
                // If a grant was the reason this subject had access, say why it stopped working
                return (false, denyReason != REASON_NO_PERMISSION ? denyReason : REASON_WRONG_DEPARTMENT);
            }
        }

        return (true, REASON_ALLOWED);
    }
}
