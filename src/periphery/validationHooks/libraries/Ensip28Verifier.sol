// SPDX-License-Identifier: MIT
// Copied from the Ether8 repository (contracts/src/ensip28/Ensip28Verifier.sol), MIT. Keep the two identical.
pragma solidity ^0.8.25;

/// @title Ensip28Verifier
/// @notice ENSIP-28 account-consent checks. Every listed account is judged on its own, and the
///         checks run in a fixed order so each rejection has exactly one reason.
/// @dev Accounts on another chain can only be checked by `ecrecover`, since their code is not
///      visible here: a contract account there is reported as a signature mismatch, and an
///      EIP-7702-delegated EOA there is accepted on its key alone. Callers that gate value on the
///      result must require `accountChainId == block.chainid`.
library Ensip28Verifier {
    enum Reason {
        None,
        NoRecord,
        MalformedRecord,
        ZeroExpiry,
        EmptySignature,
        Expired,
        ExpiryTooFar,
        Erc1271Reverted,
        Erc1271Rejected,
        SignatureMismatch
    }

    uint256 internal constant TWO_YEARS = 730 days;

    /// @dev keccak256("Consent(bytes32 node,uint256 accountChainId,address account,uint256 expiresAt)")
    bytes32 internal constant CONSENT_TYPEHASH = 0x8dff32c14409d396587044aa7663b77f60b1d374ec13710f3f0acdc3a810a94d;
    /// @dev keccak256("EIP712Domain(string name,string version,uint256 chainId)")
    bytes32 internal constant DOMAIN_TYPEHASH = 0xc2f8787176b8ac6bf7215b4adcc1e069bf4ab82d9ab1df05a57a91d425935b6e;
    /// @dev keccak256("ENS Name Owned Accounts"), keccak256("1")
    bytes32 internal constant NAME_HASH = keccak256('ENS Name Owned Accounts');
    bytes32 internal constant VERSION_HASH = keccak256('1');

    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    function domainSeparator(uint256 recordsChainId) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, recordsChainId));
    }

    function consentHash(
        uint256 recordsChainId,
        bytes32 node,
        uint256 accountChainId,
        address account,
        uint256 expiresAt
    ) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(CONSENT_TYPEHASH, node, accountChainId, account, expiresAt));
        return keccak256(abi.encodePacked('\x19\x01', domainSeparator(recordsChainId), structHash));
    }

    /// @param record The account's proof data record: `abi.encode(uint256 expiresAt, bytes signature)`.
    function verify(bytes memory record, uint256 recordsChainId, bytes32 node, uint256 accountChainId, address account)
        internal
        view
        returns (Reason)
    {
        if (record.length == 0) return Reason.NoRecord;
        (bool ok, uint256 expiresAt, bytes memory signature) = decodeProof(record);
        if (!ok) return Reason.MalformedRecord;
        if (expiresAt == 0) return Reason.ZeroExpiry;
        if (signature.length == 0) return Reason.EmptySignature;
        // ENSIP-28 defines expiry against block time, over windows far longer than its drift.
        // forge-lint: disable-next-line(block-timestamp)
        if (expiresAt <= block.timestamp) return Reason.Expired;
        // forge-lint: disable-next-line(block-timestamp)
        if (expiresAt - block.timestamp > TWO_YEARS) return Reason.ExpiryTooFar;

        bytes32 hash = consentHash(recordsChainId, node, accountChainId, account, expiresAt);
        if (accountChainId == block.chainid && account.code.length != 0) {
            return _erc1271(account, hash, signature);
        }
        return _recover(hash, signature) == account && account != address(0) ? Reason.None : Reason.SignatureMismatch;
    }

    /// @dev Accepts only the canonical ABI encoding of `(uint256, bytes)`.
    function decodeProof(bytes memory data) internal pure returns (bool ok, uint256 expiresAt, bytes memory signature) {
        if (data.length < 96) return (false, 0, '');
        uint256 offset;
        uint256 len;
        assembly ('memory-safe') {
            expiresAt := mload(add(data, 32))
            offset := mload(add(data, 64))
            len := mload(add(data, 96))
        }
        if (offset != 64 || len > data.length) return (false, 0, '');
        uint256 padded = (len + 31) & ~uint256(31);
        if (data.length != 96 + padded) return (false, 0, '');
        signature = new bytes(len);
        bytes32 tail;
        assembly ('memory-safe') {
            let src := add(data, 128)
            let dst := add(signature, 32)
            for { let i := 0 } lt(i, padded) { i := add(i, 32) } { mstore(add(dst, i), mload(add(src, i))) }
            if padded { tail := mload(add(src, sub(padded, 32))) }
        }
        // Padding bytes after the signature must be zero.
        if (padded != len && uint256(tail) << ((32 - (padded - len)) * 8) != 0) return (false, 0, '');
        return (true, expiresAt, signature);
    }

    function _erc1271(address account, bytes32 hash, bytes memory signature) private view returns (Reason) {
        bytes memory data = abi.encodeWithSelector(ERC1271_MAGIC, hash, signature);
        bool success;
        uint256 size;
        bytes32 word;
        // Copy at most one word of return data, so a wallet cannot exhaust gas with a huge return.
        assembly ('memory-safe') {
            success := staticcall(gas(), account, add(data, 32), mload(data), 0, 32)
            size := returndatasize()
            word := mload(0)
        }
        if (!success) return Reason.Erc1271Reverted;
        // Like OpenZeppelin SignatureChecker: at least one word, and the first word is the padded magic value.
        return size >= 32 && word == bytes32(ERC1271_MAGIC) ? Reason.None : Reason.Erc1271Rejected;
    }

    function _recover(bytes32 hash, bytes memory signature) private pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ('memory-safe') {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        if (v != 27 && v != 28) return address(0);
        return ecrecover(hash, v, r, s);
    }
}
