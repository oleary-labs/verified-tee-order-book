// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice One identity-signature scheme. The registry dispatches on a
///         member's scheme ID and never hard-codes a scheme, so a node can
///         move to a new one by registering (scheme ID, public key).
/// @dev    Differs from the research doc's interface in two ways, both found
///         necessary in the spike: it takes the registry's 32-byte digest
///         rather than arbitrary bytes, and it reports the one-time index
///         a stateful scheme used, which the registry must enforce.
interface IIdentityVerifier {
    /// @return valid    whether `signature` by `publicKey` signs `digest`
    /// @return stateful whether the scheme has one-time indices
    /// @return index    the one-time index used (stateful schemes only)
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool valid, bool stateful, uint64 index);
}
