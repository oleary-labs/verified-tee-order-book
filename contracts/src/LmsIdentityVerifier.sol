// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IIdentityVerifier} from "./IIdentityVerifier.sol";
import {LMS} from "./LMS.sol";

/// @notice Scheme 1: LMS (RFC 8554), SHA-256 only. The node signs the
///         registry's 32-byte digest; the one-time index is the leaf q.
contract LmsIdentityVerifier is IIdentityVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        pure
        returns (bool valid, bool stateful, uint64 index)
    {
        if (signature.length < 4) return (false, true, 0);
        valid = LMS.verify(publicKey, abi.encodePacked(digest), signature);
        return (valid, true, uint32(bytes4(signature[0:4])));
    }
}
