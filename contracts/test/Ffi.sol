// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";

/// Calls the Rust signer (crates/kms-identity; build it with
/// `cargo build --release -p kms-identity`), so on-chain verification is
/// tested against an independent implementation, not its own vectors.
abstract contract Ffi is Test {
    string internal constant BIN = "../target/release/kms-identity";

    function _run(string[] memory args) internal returns (bytes memory) {
        return vm.ffi(args);
    }

    function lmsPublicKey(string memory params, bytes32 seed, bytes16 id) internal returns (bytes memory) {
        string[] memory a = new string[](8);
        (a[0], a[1], a[2], a[3]) = (BIN, "pubkey", "--params", params);
        (a[4], a[5], a[6], a[7]) = ("--seed", vm.toString(seed), "--id", vm.toString(abi.encodePacked(id)));
        return _run(a);
    }

    function lmsSign(string memory params, bytes32 seed, bytes16 id, uint256 leaf, bytes memory message)
        internal
        returns (bytes memory)
    {
        string[] memory a = new string[](12);
        (a[0], a[1], a[2], a[3]) = (BIN, "sign", "--params", params);
        (a[4], a[5], a[6], a[7]) = ("--seed", vm.toString(seed), "--id", vm.toString(abi.encodePacked(id)));
        (a[8], a[9], a[10], a[11]) = ("--leaf", vm.toString(leaf), "--message", vm.toString(message));
        return _run(a);
    }

    function rustDigest(address registry, uint32 node, string memory kind, uint64 epoch, bytes32 payload)
        internal
        returns (bytes32)
    {
        string[] memory a = new string[](14);
        (a[0], a[1], a[2], a[3]) = (BIN, "digest", "--chain-id", vm.toString(block.chainid));
        (a[4], a[5], a[6], a[7]) = ("--registry", vm.toString(registry), "--node", vm.toString(node));
        (a[8], a[9], a[10], a[11]) = ("--kind", kind, "--epoch", vm.toString(epoch));
        (a[12], a[13]) = ("--payload", vm.toString(payload));
        return bytes32(_run(a));
    }

    function ecdsaAddress(bytes32 secret) internal returns (address) {
        string[] memory a = new string[](4);
        (a[0], a[1], a[2], a[3]) = (BIN, "ecdsa-address", "--secret", vm.toString(secret));
        return address(bytes20(_run(a)));
    }

    function ecdsaSign(bytes32 secret, bytes32 digest) internal returns (bytes memory) {
        string[] memory a = new string[](6);
        (a[0], a[1], a[2], a[3]) = (BIN, "ecdsa-sign", "--secret", vm.toString(secret));
        (a[4], a[5]) = ("--digest", vm.toString(digest));
        return _run(a);
    }

    function slice(bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i = from; i < to; i++) {
            out[i - from] = b[i];
        }
    }
}
