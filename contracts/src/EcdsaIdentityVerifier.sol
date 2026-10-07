// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IIdentityVerifier} from "./IIdentityVerifier.sol";

/// @notice Scheme 0: an Ethereum address, signing the registry's digest
///         directly (65 bytes, r || s || v). The PoC's identity, and what a
///         node rotates away from.
contract EcdsaIdentityVerifier is IIdentityVerifier {
    // secp256k1 order / 2: higher s values are the malleable twin.
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        pure
        returns (bool valid, bool stateful, uint64 index)
    {
        if (publicKey.length != 20 || signature.length != 65) return (false, false, 0);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > HALF_N || (v != 27 && v != 28)) return (false, false, 0);
        address signer = ecrecover(digest, v, r, s);
        return (signer != address(0) && signer == address(bytes20(publicKey)), false, 0);
    }
}
