// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {console} from "forge-std/Test.sol";
import {Ffi} from "./Ffi.sol";
import {LMS} from "../src/LMS.sol";

contract LMSHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig) external pure returns (bool) {
        return LMS.verify(pk, message, sig);
    }
}

/// The verifier against RFC 8554's own vectors, and against signatures from
/// the Rust signer across parameter sets, with the nine corruptions from the
/// research doc.
contract LMSTest is Ffi {
    LMSHarness h;

    function setUp() public {
        h = new LMSHarness();
    }

    function _measure(bytes memory pk, bytes memory m, bytes memory s) internal view returns (bool ok, uint256 gas) {
        uint256 g = gasleft();
        ok = h.verify(pk, m, s);
        gas = g - gasleft();
    }

    /// Both levels of both RFC test cases: the top tree signs the second
    /// tree's public key, which signs the message.
    function test_rfc8554_vectors() public view {
        string memory json = vm.readFile("../crates/kms-identity/tests/vectors/rfc8554.json");
        string[2] memory names = [".tc1", ".tc2"];
        uint256[2] memory topLen = [uint256(1292), 2508]; // H5/W8, H10/W4
        for (uint256 i = 0; i < 2; i++) {
            bytes memory hpk = vm.parseJsonBytes(json, string.concat(names[i], ".hss_public_key"));
            bytes memory hsig = vm.parseJsonBytes(json, string.concat(names[i], ".hss_signature"));
            bytes memory message = vm.parseJsonBytes(json, string.concat(names[i], ".message"));
            bytes memory pk = slice(hpk, 4, hpk.length);
            bytes memory topSig = slice(hsig, 4, 4 + topLen[i]);
            bytes memory pk2 = slice(hsig, 4 + topLen[i], 4 + topLen[i] + 56);
            bytes memory sig2 = slice(hsig, 4 + topLen[i] + 56, hsig.length);
            assertTrue(h.verify(pk, pk2, topSig), "top level");
            assertTrue(h.verify(pk2, message, sig2), "second level");
            message[0] ^= 0x01;
            assertFalse(h.verify(pk2, message, sig2), "tampered message");
        }
    }

    /// Signatures from the Rust signer, every parameter set a node might
    /// use; logs execution gas per verification.
    function test_rust_signatures_verify_and_gas() public {
        string[6] memory params = ["h5w1", "h5w2", "h5w4", "h5w8", "h10w4", "h15w4"];
        uint256[6] memory sigLen = [uint256(8684), 4460, 2348, 1292, 2508, 2668];
        bytes memory message = abi.encodePacked(sha256("epoch post"));
        for (uint256 i = 0; i < params.length; i++) {
            bytes32 seed = keccak256(abi.encode("seed", i));
            bytes16 id = bytes16(keccak256(abi.encode("id", i)));
            bytes memory pk = lmsPublicKey(params[i], seed, id);
            bytes memory sig = lmsSign(params[i], seed, id, 3, message);
            assertEq(sig.length, sigLen[i], params[i]);
            (bool ok, uint256 gas) = _measure(pk, message, sig);
            assertTrue(ok, params[i]);
            console.log(string.concat(params[i], ": signature bytes, verify gas"), sig.length, gas);
        }
    }

    /// The research doc's nine corruptions, on an H10/W4 signature (the
    /// production parameters' tree shape).
    function test_corruptions_rejected() public {
        bytes32 seed = keccak256("corrupt-seed");
        bytes16 id = bytes16(keccak256("corrupt-id"));
        bytes memory pk = lmsPublicKey("h10w4", seed, id);
        bytes memory message = abi.encodePacked(sha256("message"));
        bytes memory sig = lmsSign("h10w4", seed, id, 7, message);
        assertTrue(h.verify(pk, message, sig));

        bytes memory m2 = bytes.concat(message);
        m2[0] ^= 0x01;
        assertFalse(h.verify(pk, m2, sig), "message");
        _flipPk(pk, 8, message, sig, "identifier I");
        _flipPk(pk, 40, message, sig, "root");
        _flipPk(pk, 3, message, sig, "LMS type in the key");
        _flipSig(pk, message, sig, 3, "leaf index q");
        _flipSig(pk, message, sig, 10, "randomizer C");
        _flipSig(pk, message, sig, 50, "chain value y");
        _flipSig(pk, message, sig, sig.length - 10, "path");
        _flipSig(pk, message, sig, 7, "OTS type in the signature");
        assertFalse(h.verify(pk, message, bytes.concat(sig, hex"00")), "length (longer)");
        assertFalse(h.verify(pk, message, slice(sig, 0, sig.length - 1)), "length (shorter)");
        // A leaf index past the tree.
        bytes memory big = bytes.concat(sig);
        big[2] = 0x04; // q = 0x0400... = 1024 + 7
        assertFalse(h.verify(pk, message, big), "leaf past the tree");
    }

    function _flipPk(bytes memory pk, uint256 at, bytes memory m, bytes memory s, string memory what) internal view {
        bytes memory p = bytes.concat(pk);
        p[at] ^= 0x01;
        assertFalse(h.verify(p, m, s), what);
    }

    function _flipSig(bytes memory pk, bytes memory m, bytes memory s, uint256 at, string memory what) internal view {
        bytes memory b = bytes.concat(s);
        b[at] ^= 0x01;
        assertFalse(h.verify(pk, m, b), what);
    }
}
