// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {stdJson} from 'forge-std/StdJson.sol';
import {Test} from 'forge-std/Test.sol';
import {Ensip28Verifier} from 'src/periphery/validationHooks/libraries/Ensip28Verifier.sol';

/// Wallet whose ERC-1271 behaviour is chosen by storage, so one runtime can be etched anywhere.
contract MockWallet {
    uint256 public mode; // 1 owner, 2 always magic, 3 wrong value, 4 returns nothing, 5 reverts, 6 magic + extra word, 7 1 MB return
    address public owner;

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        uint256 m = mode;
        if (m == 1) {
            if (sig.length != 65) return 0xffffffff;
            uint8 v = uint8(sig[64]);
            if (v < 27) v += 27;
            address s = ecrecover(hash, v, bytes32(sig[0:32]), bytes32(sig[32:64]));
            return s == owner && s != address(0) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
        }
        if (m == 2) return 0x1626ba7e;
        if (m == 4) assembly { return(0, 0) }
        if (m == 5) revert();
        if (m == 7) {
            assembly {
                mstore(0, 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
                return(0, 1048576)
            }
        }
        if (m == 6) {
            assembly {
                mstore(0, 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
                mstore(32, 0)
                return(0, 64)
            }
        }
        return 0xffffffff;
    }
}

contract Harness {
    function verify(
        bytes calldata record,
        uint256 recordsChainId,
        bytes32 node,
        uint256 accountChainId,
        address account
    ) external view returns (Ensip28Verifier.Reason) {
        return Ensip28Verifier.verify(record, recordsChainId, node, accountChainId, account);
    }
}

contract Ensip28VerifierTest is Test {
    using stdJson for string;

    Harness internal h;
    bytes internal walletCode;

    function setUp() public {
        h = new Harness();
        walletCode = address(new MockWallet()).code;
    }

    function _path() internal view returns (string memory) {
        return vm.envOr(
            'ENSIP28_VECTORS',
            string.concat(vm.projectRoot(), '/test/periphery/validationHooks/fixtures/ensip28.vectors.json')
        );
    }

    function _reason(string memory r) internal pure returns (Ensip28Verifier.Reason) {
        bytes32 k = keccak256(bytes(r));
        if (k == keccak256('no_record')) return Ensip28Verifier.Reason.NoRecord;
        if (k == keccak256('malformed_record')) return Ensip28Verifier.Reason.MalformedRecord;
        if (k == keccak256('zero_expiry')) return Ensip28Verifier.Reason.ZeroExpiry;
        if (k == keccak256('empty_signature')) return Ensip28Verifier.Reason.EmptySignature;
        if (k == keccak256('expired')) return Ensip28Verifier.Reason.Expired;
        if (k == keccak256('expiry_too_far')) return Ensip28Verifier.Reason.ExpiryTooFar;
        if (k == keccak256('erc1271_reverted')) return Ensip28Verifier.Reason.Erc1271Reverted;
        if (k == keccak256('erc1271_rejected')) return Ensip28Verifier.Reason.Erc1271Rejected;
        if (k == keccak256('signature_mismatch')) return Ensip28Verifier.Reason.SignatureMismatch;
        revert(string.concat('unknown reason ', r));
    }

    function _mode(string memory b) internal pure returns (uint256) {
        bytes32 k = keccak256(bytes(b));
        if (k == keccak256('owner')) return 1;
        if (k == keccak256('always_magic')) return 2;
        if (k == keccak256('wrong_value')) return 3;
        if (k == keccak256('returns_nothing')) return 4;
        if (k == keccak256('reverts')) return 5;
        if (k == keccak256('magic_long')) return 6;
        revert(string.concat('unknown behaviour ', b));
    }

    function _installCode(string memory json, string memory a, address account) internal {
        string memory key = string.concat(a, '.code');
        if (!vm.keyExistsJson(json, string.concat(key, '.behaviour'))) {
            vm.etch(account, '');
            return;
        }
        vm.etch(account, walletCode);
        vm.store(account, bytes32(uint256(0)), bytes32(_mode(json.readString(string.concat(key, '.behaviour')))));
        if (vm.keyExistsJson(json, string.concat(key, '.owner'))) {
            vm.store(
                account, bytes32(uint256(1)), bytes32(uint256(uint160(json.readAddress(string.concat(key, '.owner')))))
            );
        }
    }

    function _check(string memory json, string memory c, uint256 j, string memory id) internal view {
        string memory a = string.concat(c, '.accounts[', vm.toString(j), ']');
        Ensip28Verifier.Reason got = h.verify(
            json.readBytes(string.concat(a, '.recordData')),
            json.readUint(string.concat(c, '.recordsChainId')),
            json.readBytes32(string.concat(c, '.node')),
            json.readUint(string.concat(c, '.accountChainId')),
            json.readAddress(string.concat(a, '.account'))
        );
        Ensip28Verifier.Reason want = json.readBool(string.concat(a, '.expect.verified'))
            ? Ensip28Verifier.Reason.None
            : _reason(json.readString(string.concat(a, '.expect.reason')));
        assertEq(uint8(got), uint8(want), string.concat(id, ' account ', vm.toString(j)));
    }

    function test_vectors() public {
        string memory json = vm.readFile(_path());
        uint256 total;
        for (uint256 i; vm.keyExistsJson(json, string.concat('.cases[', vm.toString(i), ']')); ++i) {
            string memory c = string.concat('.cases[', vm.toString(i), ']');
            string memory id = json.readString(string.concat(c, '.id'));
            vm.chainId(json.readUint(string.concat(c, '.recordsChainId')));
            vm.warp(json.readUint(string.concat(c, '.now')));

            // Install every account's code first: results must not depend on listing order.
            uint256 n;
            while (vm.keyExistsJson(json, string.concat(c, '.accounts[', vm.toString(n), ']'))) {
                string memory a = string.concat(c, '.accounts[', vm.toString(n), ']');
                _installCode(json, a, json.readAddress(string.concat(a, '.account')));
                ++n;
            }
            for (uint256 j; j < n; ++j) {
                _check(json, c, j, id);
                ++total;
            }
        }
        assertGt(total, 30, 'vectors not loaded');
    }

    /// A wallet returning 1 MB must not exhaust a 3M-gas caller.
    function test_returnBombIsBounded() public {
        address wallet = address(0xB0B0);
        vm.etch(wallet, walletCode);
        vm.store(wallet, bytes32(uint256(0)), bytes32(uint256(7)));
        vm.warp(1_800_000_000);
        bytes memory record = abi.encode(uint256(1_800_000_060), hex'1234');
        Ensip28Verifier.Reason r = h.verify{gas: 3_000_000}(record, block.chainid, bytes32(0), block.chainid, wallet);
        assertEq(uint8(r), uint8(Ensip28Verifier.Reason.None));
    }
}
