// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title LMS signature verification (RFC 8554), SHA-256 with 32-byte hashes.
/// @notice CANDIDATE CODE - UNAUDITED. Verifies a single-tree LMS signature
///         (no HSS wrapper). Byte formats follow RFC 8554 exactly:
///
///   public key : u32 lmsType | u32 otsType | I[16] | root[32]             (56 bytes)
///   signature  : u32 q | u32 otsType | C[32] | y[p][32] | u32 lmsType | path[h][32]
///
///         Verification is RFC 8554 Algorithm 4b (recompute the one-time
///         public key from hash chains) followed by Algorithm 6a (walk the
///         Merkle path to the root).
///
///         From docs/research-kms-design.md, with one change found in the
///         spike: `message` is `memory`, not `calldata`, so a contract can
///         verify a digest it computed itself (the registry signs its own
///         domain-separated digest).
///
///         This library only answers "is this signature valid for this key".
///         One-time use of each leaf index q is the CALLER's job: store the
///         last used q and reject anything not strictly greater.
library LMS {
    // Domain separators, RFC 8554 section 7.1.
    bytes2 private constant D_PBLC = 0x8080;
    bytes2 private constant D_MESG = 0x8181;
    bytes2 private constant D_LEAF = 0x8282;
    bytes2 private constant D_INTR = 0x8383;

    struct Params {
        uint256 h; // tree height
        uint256 w; // Winternitz width in bits (1, 2, 4 or 8)
        uint256 p; // number of hash chains
        uint256 ls; // left shift applied to the checksum
    }

    function verify(bytes calldata pk, bytes memory message, bytes calldata sig) internal pure returns (bool) {
        if (pk.length != 56) return false;
        Params memory prm = _params(bytes4(pk[0:4]), bytes4(pk[4:8]));
        if (prm.h == 0) return false; // unknown parameter set

        // Exact length check: 4 (q) + 4 (otsType) + 32 (C) + 32p (y) + 4 (lmsType) + 32h (path)
        uint256 pathStart = 44 + 32 * prm.p;
        if (sig.length != pathStart + 32 * prm.h) return false;
        if (bytes4(sig[4:8]) != bytes4(pk[4:8])) return false; // otsType must match key
        if (bytes4(sig[pathStart - 4:pathStart]) != bytes4(pk[0:4])) return false; // lmsType too

        uint32 q = uint32(bytes4(sig[0:4]));
        if (q >= (1 << prm.h)) return false;

        bytes16 id = bytes16(pk[8:24]);
        bytes32 kc = _otsCandidate(prm, id, q, message, sig[8:pathStart - 4]);
        return _merkleRoot(prm.h, id, q, kc, sig[pathStart:]) == bytes32(pk[24:56]);
    }

    /// RFC 8554 Algorithm 4b. `ots` is C[32] followed by y[p][32].
    function _otsCandidate(Params memory prm, bytes16 id, uint32 q, bytes memory message, bytes calldata ots)
        private
        pure
        returns (bytes32)
    {
        bytes32 Q = sha256(abi.encodePacked(id, q, D_MESG, ots[0:32], message));
        return _chains(_digits(Q, prm), (1 << prm.w) - 1, id, q, ots[32:]);
    }

    /// Complete each hash chain and hash the results together.
    /// digits[i] is where chain i starts; every chain ends at position `last`.
    function _chains(uint256[] memory digits, uint256 last, bytes16 id, uint32 q, bytes calldata y)
        private
        pure
        returns (bytes32)
    {
        // Chain step input, 55 bytes:  I[16] | q[4] | i[2] | j[1] | tmp[32]
        bytes memory step = new bytes(55);
        _put(step, 0, bytes32(id));
        _put(step, 16, bytes32(bytes4(q)));

        // Final hash input:  I[16] | q[4] | D_PBLC[2] | z[p][32]
        bytes memory kbuf = new bytes(22 + 32 * digits.length);
        _put(kbuf, 0, bytes32(id));
        _put(kbuf, 16, bytes32(bytes4(q)));
        _put(kbuf, 20, bytes32(D_PBLC));

        for (uint256 i = 0; i < digits.length; i++) {
            _put(step, 20, bytes32(bytes2(uint16(i))));
            bytes32 z = bytes32(y[32 * i:32 * i + 32]);
            for (uint256 j = digits[i]; j < last; j++) {
                step[22] = bytes1(uint8(j));
                _put(step, 23, z);
                z = sha256(step);
            }
            _put(kbuf, 22 + 32 * i, z);
        }
        return sha256(kbuf);
    }

    /// RFC 8554 Algorithm 6a.
    function _merkleRoot(uint256 h, bytes16 id, uint32 q, bytes32 kc, bytes calldata path)
        private
        pure
        returns (bytes32 tmp)
    {
        uint256 node = (1 << h) + q;
        tmp = sha256(abi.encodePacked(id, uint32(node), D_LEAF, kc));
        for (uint256 i = 0; i < h; i++) {
            bytes32 sibling = bytes32(path[32 * i:32 * i + 32]);
            uint32 parent = uint32(node >> 1);
            if (node & 1 == 1) {
                tmp = sha256(abi.encodePacked(id, parent, D_INTR, sibling, tmp));
            } else {
                tmp = sha256(abi.encodePacked(id, parent, D_INTR, tmp, sibling));
            }
            node = parent;
        }
    }

    /// Split (Q || checksum) into p digits of w bits each, most significant
    /// first. The checksum is RFC 8554 Algorithm 2.
    function _digits(bytes32 Q, Params memory prm) private pure returns (uint256[] memory digits) {
        digits = new uint256[](prm.p);
        uint256 w = prm.w;
        uint256 mask = (1 << w) - 1;
        uint256 inQ = 256 / w; // digits taken from Q; the rest come from the checksum
        uint256 sum = 0;
        for (uint256 i = 0; i < inQ; i++) {
            uint256 d = (uint256(Q) >> (256 - w * (i + 1))) & mask;
            digits[i] = d;
            sum += mask - d;
        }
        uint256 cksm = (sum << prm.ls) & 0xffff;
        for (uint256 i = inQ; i < prm.p; i++) {
            digits[i] = (cksm >> (16 - w * (i - inQ + 1))) & mask;
        }
    }

    /// Parameter sets from RFC 8554 (SHA-256, n = m = 32).
    /// Returns h == 0 if either type code is not supported.
    function _params(bytes4 lmsType, bytes4 otsType) private pure returns (Params memory prm) {
        uint256 h;
        if (lmsType == 0x00000005) h = 5;
        else if (lmsType == 0x00000006) h = 10;
        else if (lmsType == 0x00000007) h = 15;
        else if (lmsType == 0x00000008) h = 20;
        else if (lmsType == 0x00000009) h = 25;
        else return prm;

        if (otsType == 0x00000001) (prm.w, prm.p, prm.ls) = (1, 265, 7);
        else if (otsType == 0x00000002) (prm.w, prm.p, prm.ls) = (2, 133, 6);
        else if (otsType == 0x00000003) (prm.w, prm.p, prm.ls) = (4, 67, 4);
        else if (otsType == 0x00000004) (prm.w, prm.p, prm.ls) = (8, 34, 0);
        else return prm;

        prm.h = h;
    }

    /// Overwrite 32 bytes of `buf` starting at `offset`. The only assembly in
    /// the library; bounds are checked so it can never write outside `buf`.
    function _put(bytes memory buf, uint256 offset, bytes32 word) private pure {
        require(offset + 32 <= buf.length, "LMS: write out of bounds");
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), offset), word)
        }
    }
}
