// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IIdentityVerifier} from "./IIdentityVerifier.sol";

/// @title KMS registry (research spike)
/// @notice The root for who the KMS nodes are, their keys, the epoch
///         schedule, and checkpoints of the announcement chain. Per-epoch
///         agreement happens off chain: each epoch's announcement is valid
///         once t members of the previous one sign it (a link). Anyone may
///         checkpoint a link here with t signatures by members' registered
///         keys; authority comes from the signatures, not the sender.
///
///         Identity is pluggable (scheme 0: ECDSA address; scheme 1: LMS).
///         For stateful schemes the registry is the counter: it records each
///         node's last one-time index and accepts only strictly greater ones,
///         so a leaf can be accepted at most once, ever.
///
///         A node's identity doesn't survive a restart (TDX keeps nothing),
///         so a restarted node makes a fresh key and re-keys: its operator
///         pre-signs a standing ticket for the node's next rotation, and
///         anyone submits it with the new key and its attestation. The
///         registry can't check a TDX quote cheaply; it records the evidence
///         and peers check it.
///
///         Epochs are `epochLength` long from `genesis`, until an emergency
///         epoch (say after a security upgrade) anchors the next epoch to
///         start sooner, and raises that epoch's generation: a checkpoint for
///         the new generation supersedes one for the old.
///
///         Spike scope: membership and emergencies are set by an admin (the
///         research doc's phase 0); member governance comes later.
contract KmsRegistry {
    uint8 public constant LINK = 1;
    uint8 public constant ROTATE = 2;
    uint8 public constant REKEY = 3;

    struct Member {
        uint16 scheme;
        bool active;
        /// A stateful key has used an index (`lastIndex` is meaningful).
        bool used;
        uint64 lastIndex;
        /// Rotations so far: the epoch field of the next rotation message.
        uint64 rotations;
        /// Signs re-key tickets (or calls `rekey` itself).
        address operator;
        bytes publicKey;
    }

    struct Anchor {
        uint64 epoch;
        uint64 start;
    }

    struct Checkpoint {
        uint64 epoch;
        uint64 generation;
        bytes32 hash;
    }

    address public immutable admin;
    uint64 public immutable genesis;
    uint64 public immutable epochLength;
    mapping(uint16 => IIdentityVerifier) public verifiers;
    mapping(uint32 => Member) internal members;
    uint32 public activeCount;
    /// The latest checkpoint of the announcement chain.
    Checkpoint public latest;
    /// Emergency epochs, in order.
    Anchor[] public anchors;

    event MemberAdded(uint32 indexed node, uint16 scheme, bytes publicKey);
    event MemberRemoved(uint32 indexed node);
    event Checkpointed(uint64 indexed epoch, uint64 generation, bytes32 hash);
    event Rotated(uint32 indexed node, uint16 scheme, bytes publicKey);
    /// The evidence is only logged: peers read and check it.
    event Rekeyed(uint32 indexed node, uint64 rotation, uint16 scheme, bytes publicKey, bytes evidence);
    event EmergencyEpoch(uint64 indexed epoch, uint64 start);

    error NotAdmin();
    error NotMember();
    error AlreadyMember();
    error UnknownScheme();
    error BadSignature();
    error IndexNotIncreasing(uint64 last, uint64 got);
    error StaleCheckpoint();
    error SignersNotIncreasing();
    error TooFewSigners(uint256 got, uint256 need);

    constructor(address admin_, uint64 genesis_, uint64 epochLength_) {
        (admin, genesis, epochLength) = (admin_, genesis_, epochLength_);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    function setVerifier(uint16 scheme, IIdentityVerifier verifier) external onlyAdmin {
        verifiers[scheme] = verifier;
    }

    function addMember(uint32 node, address operator, uint16 scheme, bytes calldata publicKey) external onlyAdmin {
        if (members[node].active) revert AlreadyMember();
        if (address(verifiers[scheme]) == address(0)) revert UnknownScheme();
        Member storage m = members[node];
        // A re-added node keeps its rotation count, so old rotation
        // signatures and tickets stay unusable.
        (m.scheme, m.active, m.used, m.lastIndex) = (scheme, true, false, 0);
        (m.operator, m.publicKey) = (operator, publicKey);
        activeCount += 1;
        emit MemberAdded(node, scheme, publicKey);
    }

    function removeMember(uint32 node) external onlyAdmin {
        Member storage m = _active(node);
        m.active = false;
        activeCount -= 1;
        emit MemberRemoved(node);
    }

    /// floor(2n/3) + 1 of the active members.
    function threshold() public view returns (uint256) {
        return (2 * uint256(activeCount)) / 3 + 1;
    }

    function member(uint32 node) external view returns (Member memory) {
        return members[node];
    }

    /// The message a node signs: domain-separated by registry, chain, node,
    /// kind and epoch. Mirrored by `kms_identity::message::digest`.
    function digest(uint32 node, uint8 kind, uint64 epoch, bytes32 payload) public view returns (bytes32) {
        return sha256(abi.encodePacked("KMS-REGISTRY-V1", block.chainid, address(this), node, kind, epoch, payload));
    }

    /// Checkpoints the announcement chain: `hash` is epoch `epoch`'s
    /// announcement, linked by `nodes` (strictly increasing) with `sigs` over
    /// `digest(node, LINK, epoch, hash)`, checked against their registered
    /// keys. Needs `threshold()` of them, and a later (epoch, generation)
    /// than the last checkpoint; epochs may be skipped.
    function checkpoint(uint64 epoch, bytes32 hash, uint32[] calldata nodes, bytes[] calldata sigs) external {
        uint64 g = generation(epoch);
        if (epoch < latest.epoch || (epoch == latest.epoch && g <= latest.generation)) revert StaleCheckpoint();
        uint256 need = threshold();
        if (nodes.length < need || sigs.length != nodes.length) revert TooFewSigners(nodes.length, need);
        for (uint256 i = 0; i < nodes.length; i++) {
            if (i > 0 && nodes[i] <= nodes[i - 1]) revert SignersNotIncreasing();
            _authorise(_active(nodes[i]), digest(nodes[i], LINK, epoch, hash), sigs[i]);
        }
        latest = Checkpoint(epoch, g, hash);
        emit Checkpointed(epoch, g, hash);
    }

    /// How many emergencies have re-anchored `epoch` (or an earlier one):
    /// a checkpoint for a larger count supersedes one for a smaller.
    function generation(uint64 epoch) public view returns (uint64 g) {
        for (uint256 i = 0; i < anchors.length; i++) {
            if (anchors[i].epoch <= epoch) g++;
        }
    }

    /// The epoch at time `t`. Mirrored by `kms_node::node::epoch_of`.
    function epochOf(uint64 t) public view returns (uint64 e) {
        e = (t - genesis) / epochLength;
        for (uint256 i = 0; i < anchors.length; i++) {
            Anchor storage a = anchors[i];
            if (t >= a.start) {
                e = a.epoch + (t - a.start) / epochLength;
            } else if (e > a.epoch - 1) {
                // Before an anchor, the epoch before it lasts until it.
                e = a.epoch - 1;
            }
        }
    }

    /// When epoch `e` starts. Mirrored by `kms_node::node::epoch_start`.
    function epochStart(uint64 e) public view returns (uint64) {
        for (uint256 i = anchors.length; i > 0; i--) {
            Anchor storage a = anchors[i - 1];
            if (a.epoch <= e) return a.start + (e - a.epoch) * epochLength;
        }
        return genesis + e * epochLength;
    }

    /// The next epoch starts `lead` seconds from now, at a new generation:
    /// nodes generate its key afresh, and its new link supersedes any made. For a security
    /// upgrade, after the upgraded nodes have re-keyed.
    function emergencyEpoch(uint64 lead) external onlyAdmin {
        uint64 next = epochOf(uint64(block.timestamp)) + 1;
        uint64 start = uint64(block.timestamp) + lead;
        anchors.push(Anchor(next, start));
        emit EmergencyEpoch(next, start);
    }

    /// Registers a node's fresh identity key after a restart. Authorised by
    /// the operator calling it, or by the operator's ticket for this
    /// rotation (`digest(node, REKEY, rotations, 0)`, which names no key, so
    /// it can be signed ahead of time). `evidence` attests the new key; the
    /// registry only logs it, and peers leave out a key it doesn't attest.
    function rekey(uint32 node, uint16 scheme, bytes calldata publicKey, bytes calldata evidence, bytes calldata ticket)
        external
    {
        Member storage m = _active(node);
        if (address(verifiers[scheme]) == address(0)) revert UnknownScheme();
        if (msg.sender != m.operator) {
            (bool valid,,) =
                verifiers[0].verify(abi.encodePacked(m.operator), digest(node, REKEY, m.rotations, bytes32(0)), ticket);
            if (!valid) revert BadSignature();
        }
        emit Rekeyed(node, m.rotations, scheme, publicKey, evidence);
        (m.scheme, m.used, m.lastIndex, m.publicKey) = (scheme, false, 0, publicKey);
        m.rotations += 1;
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
