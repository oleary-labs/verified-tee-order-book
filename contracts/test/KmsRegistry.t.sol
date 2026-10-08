// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {console} from "forge-std/Test.sol";
import {Ffi} from "./Ffi.sol";
import {KmsRegistry} from "../src/KmsRegistry.sol";
import {EcdsaIdentityVerifier} from "../src/EcdsaIdentityVerifier.sol";
import {LmsIdentityVerifier} from "../src/LmsIdentityVerifier.sol";

/// The registry with LMS identities signed by the Rust signer: per-epoch
/// posts, the strictly-increasing leaf rule, domain separation, rotation,
/// and moving a node from an ECDSA identity (the PoC's) to LMS.
contract KmsRegistryTest is Ffi {
    KmsRegistry reg;
    uint32 constant NODE = 1;
    string constant P = "h10w4";
    bytes32 constant SEED = keccak256("node-1 seed");
    bytes16 constant ID = bytes16(keccak256("node-1 id"));
    address relayer = address(0xBEEF);

    function setUp() public {
        reg = new KmsRegistry(address(this));
        reg.setVerifier(0, new EcdsaIdentityVerifier());
        reg.setVerifier(1, new LmsIdentityVerifier());
        reg.addMember(NODE, 1, lmsPublicKey(P, SEED, ID));
    }

    function _post(uint64 epoch, bytes32 commitment, uint256 leaf) internal returns (bytes memory sig) {
        bytes32 d = reg.digest(NODE, reg.POST(), epoch, commitment);
        sig = lmsSign(P, SEED, ID, leaf, abi.encodePacked(d));
        // Anyone may submit: authority is the signature, not the sender.
        vm.prank(relayer);
        reg.post(NODE, epoch, commitment, sig);
    }

    function test_digest_matches_the_rust_signer() public {
        bytes32 payload = keccak256("announcement");
        assertEq(reg.digest(NODE, 1, 7, payload), rustDigest(address(reg), NODE, "post", 7, payload));
        assertEq(reg.digest(NODE, 2, 0, payload), rustDigest(address(reg), NODE, "rotate", 0, payload));
    }

    function test_posts_and_the_leaf_rule() public {
        _post(1, keccak256("e1"), 0);
        assertEq(reg.posts(NODE, 1), keccak256("e1"));
        _post(2, keccak256("e2"), 1);
        KmsRegistry.Member memory m = reg.member(NODE);
        assertTrue(m.used);
        assertEq(m.lastIndex, 1);

        // A leaf already used, or below the last one: refused, even though
        // the signature itself is valid.
        bytes32 d3 = reg.digest(NODE, 1, 3, keccak256("e3"));
        bytes memory reuse = lmsSign(P, SEED, ID, 1, abi.encodePacked(d3));
        vm.expectRevert(abi.encodeWithSelector(KmsRegistry.IndexNotIncreasing.selector, 1, 1));
        reg.post(NODE, 3, keccak256("e3"), reuse);
        bytes memory lower = lmsSign(P, SEED, ID, 0, abi.encodePacked(d3));
        vm.expectRevert(abi.encodeWithSelector(KmsRegistry.IndexNotIncreasing.selector, 1, 0));
        reg.post(NODE, 3, keccak256("e3"), lower);

        // Gaps are fine (a node that signed but whose transaction never landed).
        _post(3, keccak256("e3"), 9);
        assertEq(reg.member(NODE).lastIndex, 9);

        // One post per epoch.
        bytes32 d2 = reg.digest(NODE, 1, 2, keccak256("e2 again"));
        bytes memory again = lmsSign(P, SEED, ID, 10, abi.encodePacked(d2));
        vm.expectRevert(KmsRegistry.AlreadyPosted.selector);
        reg.post(NODE, 2, keccak256("e2 again"), again);
    }

    function test_domain_separation() public {
        bytes32 c = keccak256("commitment");
        bytes32 d = reg.digest(NODE, 1, 5, c);
        bytes memory sig = lmsSign(P, SEED, ID, 0, abi.encodePacked(d));
        // The same signature for another epoch, commitment, node or kind.
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        reg.post(NODE, 6, c, sig);
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        reg.post(NODE, 5, keccak256("other"), sig);
        // Another registry instance (same chain, different address).
        KmsRegistry other = new KmsRegistry(address(this));
        other.setVerifier(1, new LmsIdentityVerifier());
        other.addMember(NODE, 1, lmsPublicKey(P, SEED, ID));
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        other.post(NODE, 5, c, sig);
        // Not a member.
        vm.expectRevert(KmsRegistry.NotMember.selector);
        reg.post(2, 5, c, sig);
        // It does work where it was meant to.
        reg.post(NODE, 5, c, sig);
    }

    function test_rotation_to_a_new_lms_tree() public {
        _post(1, keccak256("e1"), 0);
        bytes32 seed2 = keccak256("node-1 second tree");
        bytes16 id2 = bytes16(keccak256("node-1 second id"));
        bytes memory pk2 = lmsPublicKey(P, seed2, id2);
        bytes32 payload = sha256(abi.encodePacked(uint16(1), pk2));
        bytes32 d = reg.digest(NODE, reg.ROTATE(), 0, payload);
        bytes memory sig = lmsSign(P, SEED, ID, 1, abi.encodePacked(d));
        reg.rotate(NODE, 1, pk2, sig);
        assertEq(reg.member(NODE).publicKey, pk2);
        assertFalse(reg.member(NODE).used);

        // The new tree starts at leaf 0; the old tree is no longer accepted.
        bytes32 d2 = reg.digest(NODE, 1, 2, keccak256("e2"));
        bytes memory old = lmsSign(P, SEED, ID, 2, abi.encodePacked(d2));
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        reg.post(NODE, 2, keccak256("e2"), old);
        reg.post(NODE, 2, keccak256("e2"), lmsSign(P, seed2, id2, 0, abi.encodePacked(d2)));

        // The rotation can't be replayed: the rotation count moved on.
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        reg.rotate(NODE, 1, pk2, sig);
    }

    function test_ecdsa_identity_then_rotation_to_lms() public {
        (address addr, uint256 sk) = makeAddrAndKey("node-2 ecdsa");
        reg.addMember(2, 0, abi.encodePacked(addr));
        bytes32 d = reg.digest(2, 1, 1, keccak256("e1"));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, d);
        reg.post(2, 1, keccak256("e1"), abi.encodePacked(r, s, v));

        bytes memory pk = lmsPublicKey(P, SEED, ID);
        bytes32 rd = reg.digest(2, 2, 0, sha256(abi.encodePacked(uint16(1), pk)));
        (v, r, s) = vm.sign(sk, rd);
        reg.rotate(2, 1, pk, abi.encodePacked(r, s, v));
        assertEq(reg.member(2).scheme, 1);
        bytes32 d2 = reg.digest(2, 1, 2, keccak256("e2"));
        reg.post(2, 2, keccak256("e2"), lmsSign(P, SEED, ID, 0, abi.encodePacked(d2)));
    }

    /// Scheme 0 with the Rust signer (crates/kms-identity's ECDSA key, as a
    /// KMS node will sign): its address, its posts, and the malleable twin.
    function test_rust_ecdsa_identity() public {
        bytes32 secret = keccak256("rust ecdsa node");
        address addr = ecdsaAddress(secret);
        assertEq(addr, vm.addr(uint256(secret)), "Rust and Foundry derive the same address");
        reg.addMember(9, 0, abi.encodePacked(addr));
        for (uint64 e = 1; e <= 3; e++) {
            bytes32 c = keccak256(abi.encode("commitment", e));
            bytes memory sig = ecdsaSign(secret, reg.digest(9, 1, e, c));
            assertEq(sig.length, 65);
            vm.prank(relayer);
            reg.post(9, e, c, sig);
            assertEq(reg.posts(9, e), c);
        }
        // The high-s twin of a valid signature is refused.
        bytes32 d = reg.digest(9, 1, 4, keccak256("e4"));
        bytes memory sig = ecdsaSign(secret, d);
        bytes32 r;
        bytes32 s;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        uint8 v = uint8(sig[64]);
        bytes32 highS = bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - uint256(s));
        bytes memory twin = abi.encodePacked(r, highS, v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(KmsRegistry.BadSignature.selector);
        reg.post(9, 4, keccak256("e4"), twin);
        reg.post(9, 4, keccak256("e4"), sig);
    }

    function test_gas_per_post() public {
        bytes32 c = keccak256("e1");
        bytes32 d = reg.digest(NODE, 1, 1, c);
        bytes memory sig = lmsSign(P, SEED, ID, 0, abi.encodePacked(d));
        uint256 g = gasleft();
        reg.post(NODE, 1, c, sig);
        console.log("LMS H10/W4 post: execution gas, calldata bytes", g - gasleft(), sig.length + 4 + 32 * 5);

        (address addr, uint256 sk) = makeAddrAndKey("ecdsa");
        reg.addMember(3, 0, abi.encodePacked(addr));
        bytes32 d3 = reg.digest(3, 1, 1, c);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, d3);
        g = gasleft();
        reg.post(3, 1, c, abi.encodePacked(r, s, v));
        console.log("ECDSA post: execution gas", g - gasleft());
    }
}
