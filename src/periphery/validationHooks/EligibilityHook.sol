// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IBidStorage} from '../../interfaces/IBidStorage.sol';
import {IValidationHook} from '../../interfaces/IValidationHook.sol';
import {IValidationHookIntrospection, ValidationHookIntrospection} from './ValidationHookIntrospection.sol';
import {
    IDataResolver,
    IExtendedResolver,
    IProviderBookView,
    IProviderNames,
    IScoreBookView
} from './interfaces/IEligibilitySources.sol';
import {Ensip28Verifier} from './libraries/Ensip28Verifier.sol';
import {Ownable} from '@openzeppelin/contracts/access/Ownable.sol';
import {Strings} from '@openzeppelin/contracts/utils/Strings.sol';
import {IERC165} from '@openzeppelin/contracts/utils/introspection/IERC165.sol';

interface IEligibilityHook is IValidationHookIntrospection {
    /// @notice The conditions of one auction
    struct Rules {
        /// @notice The service the auction sells a share of
        string intent;
        /// @notice The epoch whose scores decide who may bid
        uint64 scoreEpoch;
        /// @notice How many epochs a provider must have been a member before it may bid
        uint64 probationEpochs;
        /// @notice The most currency a provider, and a cluster of providers, may commit
        uint128 cap;
        /// @notice The least currency one bid may commit, so that a first bid is not free
        uint128 minBid;
    }

    /// @notice Set the rules of an auction. They cannot be changed afterwards
    function register(address auction, Rules calldata rules) external;

    /// @notice The rules of an auction; `cap` is zero if it is not registered
    function rulesOf(address auction) external view returns (Rules memory);
}

/// @notice Admits a bid to a routing-share auction only from a reliable provider acting for itself
/// @dev The auction is `msg.sender`. `hookData` is `abi.encode(string label)`, the label of the provider
///      name that the bid's owner holds. The sender of the bid must be an account of that name under
///      ENSIP-28, on this chain, so a provider may bid from a separate wallet.
///      Capping the committed currency also caps the units: they are at most `cap / floorPrice`.
///      What an outbid bid committed stays counted, since the auction does not report it back: a
///      provider that reached the cap cannot bid in that auction again.
contract EligibilityHook is IEligibilityHook, ValidationHookIntrospection, Ownable {
    struct Commitment {
        uint128 amount;
        uint128 firstBid;
    }

    IProviderNames public immutable NAMES;
    IScoreBookView public immutable SCORES;
    IProviderBookView public immutable PROVIDERS;

    mapping(address auction => Rules) internal $rules;
    /// @notice The currency a provider committed to an auction, and one more than the id of its first
    ///         bid there (zero if it has not bid), which orders providers that end up equal
    mapping(address auction => mapping(address provider => Commitment)) public committedBy;
    /// @notice The currency committed to an auction by a cluster of providers
    mapping(address auction => mapping(uint256 cluster => uint256)) public committedByCluster;

    /// @notice Emitted when the rules of an auction are set
    event AuctionRegistered(
        address indexed auction, string intent, uint64 scoreEpoch, uint64 probationEpochs, uint128 cap, uint128 minBid
    );

    /// @notice The caller is not a registered auction
    error UnknownAuction(address auction);
    /// @notice The rules are already set, or have no cap
    error InvalidRegistration();
    /// @notice The owner of the bid does not hold the provider name it gave
    error NotLiveProvider(address owner);
    /// @notice The provider has not been a member for long enough
    error InProbation(uint64 untilEpoch);
    /// @notice The provider did not meet the score floor for the intent
    error NotEligible(address owner);
    /// @notice The sender is not listed as an account of the provider name
    error AccountNotListed(address account);
    /// @notice The sender's ENSIP-28 consent does not verify
    error NoConsent(address account, Ensip28Verifier.Reason reason);
    /// @notice The bid commits less than the auction takes
    error BidTooSmall(uint128 amount, uint128 minBid);
    /// @notice The provider would commit more than the cap
    error CapExceeded(uint256 committed, uint256 cap);
    /// @notice The providers of its cluster would together commit more than the cap
    error ClusterCapExceeded(uint256 committed, uint256 cap);

    constructor(IProviderNames names, IScoreBookView scores, IProviderBookView providers, address owner_)
        Ownable(owner_)
    {
        NAMES = names;
        SCORES = scores;
        PROVIDERS = providers;
    }

    /// @inheritdoc IEligibilityHook
    function register(address auction, Rules calldata rules) external onlyOwner {
        if ($rules[auction].cap != 0 || rules.cap == 0 || rules.minBid > rules.cap) revert InvalidRegistration();
        $rules[auction] = rules;
        emit AuctionRegistered(auction, rules.intent, rules.scoreEpoch, rules.probationEpochs, rules.cap, rules.minBid);
    }

    /// @inheritdoc IEligibilityHook
    function rulesOf(address auction) external view returns (Rules memory) {
        return $rules[auction];
    }

    /// @inheritdoc IValidationHook
    function validate(uint256, uint128 amount, address owner_, address sender, bytes calldata hookData) external {
        Rules storage rules = $rules[msg.sender];
        uint256 cap = rules.cap;
        if (cap == 0) revert UnknownAuction(msg.sender);
        if (amount < rules.minBid) revert BidTooSmall(amount, rules.minBid);

        (address resolver, bytes32 node, bytes memory name) = NAMES.liveProvider(owner_, abi.decode(hookData, (string)));
        if (resolver == address(0)) revert NotLiveProvider(owner_);

        (, uint64 joinedEpoch,) = PROVIDERS.providerOf(owner_);
        uint64 clearsAt = joinedEpoch + rules.probationEpochs;
        if (SCORES.currentEpoch() < clearsAt) revert InProbation(clearsAt);
        if (!SCORES.eligible(owner_, rules.intent, rules.scoreEpoch)) revert NotEligible(owner_);

        _checkAccount(IExtendedResolver(resolver), name, node, sender);

        Commitment storage commitment = committedBy[msg.sender][owner_];
        uint256 total = uint256(commitment.amount) + amount;
        if (total > cap) revert CapExceeded(total, cap);
        // at most the cap, a uint128
        // forge-lint: disable-next-line(unsafe-typecast)
        commitment.amount = uint128(total);
        // the auction numbers this bid after the hook returns
        // forge-lint: disable-next-line(unsafe-typecast)
        if (commitment.firstBid == 0) commitment.firstBid = uint128(IBidStorage(msg.sender).nextBidId() + 1);

        uint256 cluster = PROVIDERS.clusterOf(owner_);
        if (cluster == 0) return;
        total = committedByCluster[msg.sender][cluster] + amount;
        if (total > cap) revert ClusterCapExceeded(total, cap);
        committedByCluster[msg.sender][cluster] = total;
    }

    /// @dev Extend the existing introspection support to signal that this is an IEligibilityHook
    function supportsInterface(bytes4 _interfaceId)
        public
        view
        virtual
        override(ValidationHookIntrospection, IERC165)
        returns (bool)
    {
        return super.supportsInterface(_interfaceId) || _interfaceId == type(IEligibilityHook).interfaceId;
    }

    /// @dev ENSIP-28: `account` is in `accounts[<chain>]` of the name and has a valid consent there.
    ///      Both chain ids are this chain: another chain's account could not be checked for code here.
    function _checkAccount(IExtendedResolver resolver, bytes memory name, bytes32 node, address account) internal view {
        string memory key = string.concat('accounts[', Strings.toString(block.chainid), ']');
        bytes memory listed = _data(resolver, name, node, key);

        bool found;
        for (uint256 i = 0; i < listed.length / 32 && !found; i++) {
            uint256 word;
            assembly ('memory-safe') {
                word := mload(add(listed, mul(add(i, 1), 32)))
            }
            // an address is in the low 20 bytes of its word
            // forge-lint: disable-next-line(unsafe-typecast)
            found = address(uint160(word)) == account;
        }
        if (!found) revert AccountNotListed(account);

        bytes memory proof = _data(resolver, name, node, string.concat(key, '[', Strings.toHexString(account), ']'));
        Ensip28Verifier.Reason reason = Ensip28Verifier.verify(proof, block.chainid, node, block.chainid, account);
        if (reason != Ensip28Verifier.Reason.None) revert NoConsent(account, reason);
    }

    function _data(IExtendedResolver resolver, bytes memory name, bytes32 node, string memory key)
        internal
        view
        returns (bytes memory)
    {
        return abi.decode(resolver.resolve(name, abi.encodeCall(IDataResolver.data, (node, key))), (bytes));
    }
}
