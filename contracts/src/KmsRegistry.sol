// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IIdentityVerifier} from "./IIdentityVerifier.sol";

/// @title KMS registry (research spike)
/// @notice The source of truth for who the KMS nodes are and what each has
///         committed to per epoch. Each node posts once per epoch, signed by
///         its identity key; anyone may submit the transaction, since
///         authority comes from the signature, not the sender.
///
///         Identity is pluggable (scheme 0: ECDSA address; scheme 1: LMS).
///         For stateful schemes the registry is the counter: it records each
///         node's last one-time index and accepts only strictly greater ones,
///         so a leaf can be accepted at most once, ever.
///
///         Spike scope: membership is set by an admin (the research doc's
///         phase 0); member governance comes later.
contract KmsRegistry {
    uint8 public constant POST = 1;
    uint8 public constant ROTATE = 2;

    struct Member {
        uint16 scheme;
        bool active;
        /// A stateful key has used an index (`lastIndex` is meaningful).
        bool used;
        uint64 lastIndex;
        /// Rotations so far: the epoch field of the next rotation message.
        uint64 rotations;
        bytes publicKey;
    }

    address public immutable admin;
    mapping(uint16 => IIdentityVerifier) public verifiers;
    mapping(uint32 => Member) internal members;
    /// node => epoch => the node's commitment for that epoch.
    mapping(uint32 => mapping(uint64 => bytes32)) public posts;

    event MemberAdded(uint32 indexed node, uint16 scheme, bytes publicKey);
    event MemberRemoved(uint32 indexed node);
    event Posted(uint32 indexed node, uint64 indexed epoch, bytes32 commitment);
    event Rotated(uint32 indexed node, uint16 scheme, bytes publicKey);

    error NotAdmin();
    error NotMember();
    error AlreadyMember();
    error UnknownScheme();
    error BadSignature();
    error IndexNotIncreasing(uint64 last, uint64 got);
    error AlreadyPosted();

    constructor(address admin_) {
        admin = admin_;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    function setVerifier(uint16 scheme, IIdentityVerifier verifier) external onlyAdmin {
        verifiers[scheme] = verifier;
    }

    function addMember(uint32 node, uint16 scheme, bytes calldata publicKey) external onlyAdmin {
        if (members[node].active) revert AlreadyMember();
        if (address(verifiers[scheme]) == address(0)) revert UnknownScheme();
        Member storage m = members[node];
        // A re-added node keeps its rotation count, so old rotation
        // signatures stay unusable.
        (m.scheme, m.active, m.used, m.lastIndex, m.publicKey) = (scheme, true, false, 0, publicKey);
        emit MemberAdded(node, scheme, publicKey);
    }

    function removeMember(uint32 node) external onlyAdmin {
        members[node].active = false;
        emit MemberRemoved(node);
    }

    function member(uint32 node) external view returns (Member memory) {
        return members[node];
    }

    /// The message a node signs: domain-separated by registry, chain, node,
    /// kind and epoch. Mirrored by `kms_identity::message::digest`.
    function digest(uint32 node, uint8 kind, uint64 epoch, bytes32 payload) public view returns (bytes32) {
        return sha256(abi.encodePacked("KMS-REGISTRY-V1", block.chainid, address(this), node, kind, epoch, payload));
    }

    /// A node's commitment for an epoch (its announcement and key hashes).
    function post(uint32 node, uint64 epoch, bytes32 commitment, bytes calldata signature) external {
        Member storage m = _active(node);
        if (posts[node][epoch] != bytes32(0)) revert AlreadyPosted();
        _authorise(m, digest(node, POST, epoch, commitment), signature);
        posts[node][epoch] = commitment;
        emit Posted(node, epoch, commitment);
    }

    /// Replaces a node's identity key (a new LMS tree, or a new scheme),
    /// signed by its current key.
    function rotate(uint32 node, uint16 scheme, bytes calldata publicKey, bytes calldata signature) external {
        Member storage m = _active(node);
        if (address(verifiers[scheme]) == address(0)) revert UnknownScheme();
        bytes32 payload = sha256(abi.encodePacked(scheme, publicKey));
        _authorise(m, digest(node, ROTATE, m.rotations, payload), signature);
        (m.scheme, m.used, m.lastIndex, m.publicKey) = (scheme, false, 0, publicKey);
        m.rotations += 1;
        emit Rotated(node, scheme, publicKey);
    }

    function _active(uint32 node) private view returns (Member storage m) {
        m = members[node];
        if (!m.active) revert NotMember();
    }

    function _authorise(Member storage m, bytes32 d, bytes calldata signature) private {
        (bool valid, bool stateful, uint64 index) = verifiers[m.scheme].verify(m.publicKey, d, signature);
        if (!valid) revert BadSignature();
        if (stateful) {
            if (m.used && index <= m.lastIndex) revert IndexNotIncreasing(m.lastIndex, index);
            (m.used, m.lastIndex) = (true, index);
        }
    }
}
