// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Ownable} from '@openzeppelin/contracts/access/Ownable.sol';
import {Strings} from '@openzeppelin/contracts/utils/Strings.sol';
import {IERC165} from '@openzeppelin/contracts/utils/introspection/IERC165.sol';
import {Test} from 'forge-std/Test.sol';
import {ERC20Mock} from 'openzeppelin-contracts/contracts/mocks/token/ERC20Mock.sol';
import {ContinuousClearingAuction} from 'src/ContinuousClearingAuction.sol';
import {AuctionParameters} from 'src/interfaces/IContinuousClearingAuction.sol';
import {IValidationHook} from 'src/interfaces/IValidationHook.sol';
import {FixedPoint96} from 'src/libraries/FixedPoint96.sol';
import {ValidationHookLib} from 'src/libraries/ValidationHookLib.sol';
import {EligibilityHook, IEligibilityHook} from 'src/periphery/validationHooks/EligibilityHook.sol';
import {
    IDataResolver,
    IProviderBookView,
    IProviderNames,
    IScoreBookView
} from 'src/periphery/validationHooks/interfaces/IEligibilitySources.sol';
import {Ensip28Verifier} from 'src/periphery/validationHooks/libraries/Ensip28Verifier.sol';
import {AuctionParamsBuilder} from 'test/utils/AuctionParamsBuilder.sol';
import {AuctionStepsBuilder} from 'test/utils/AuctionStepsBuilder.sol';

/// @dev One resolver, name registry, score book and provider book
contract MockSources is IProviderNames, IScoreBookView, IProviderBookView {
    mapping(string label => address) public holderOf;
    mapping(string key => bytes) public records;
    mapping(address provider => mapping(uint64 epoch => bool)) public scoredAtFloor;
    mapping(address provider => uint64) public joined;
    mapping(address account => uint256) public clusterOf;
    uint64 public currentEpoch;

    function setName(string calldata label, address holder) external {
        holderOf[label] = holder;
    }

    function setData(string calldata key, bytes calldata value) external {
        records[key] = value;
    }

    function setEligible(address provider, uint64 epoch, bool yes) external {
        scoredAtFloor[provider][epoch] = yes;
    }

    function setMember(address provider, uint64 joinedEpoch, uint256 cluster) external {
        joined[provider] = joinedEpoch;
        clusterOf[provider] = cluster;
    }

    function setEpoch(uint64 epoch) external {
        currentEpoch = epoch;
    }

    function liveProvider(address owner, string calldata label)
        external
        view
        returns (address resolver, bytes32 node, bytes memory name)
    {
        if (holderOf[label] != owner) return (address(0), 0, '');
        return (address(this), keccak256(bytes(label)), bytes(label));
    }

    function eligible(address provider, string calldata, uint64 epoch) external view returns (bool) {
        return scoredAtFloor[provider][epoch];
    }

    function providerOf(address provider) external view returns (uint8, uint64, uint128) {
        return (2, joined[provider], 0);
    }

    /// @dev Records are kept per name, so two providers can list different accounts
    function resolve(bytes calldata name, bytes calldata data) external view returns (bytes memory) {
        assert(bytes4(data[:4]) == IDataResolver.data.selector);
        (, string memory key) = abi.decode(data[4:], (bytes32, string));
        return abi.encode(records[string.concat(string(name), ':', key)]);
    }
}

/// @dev Stands for the auction that calls the hook
contract MockBids {
    uint256 public nextBidId;

    function setNextBidId(uint256 id) external {
        nextBidId = id;
    }
}

contract EligibilityHookTest is Test {
    using AuctionParamsBuilder for AuctionParameters;
    using AuctionStepsBuilder for bytes;

    string constant INTENT = 'swap-eth-usd';
    uint64 constant SCORE_EPOCH = 99;
    uint64 constant PROBATION = 10;
    uint128 constant CAP = 100 ether;

    MockSources sources;
    EligibilityHook hook;

    address auction;
    address alpha;
    uint256 alphaKey;
    address wallet;
    uint256 walletKey;

    function setUp() public {
        sources = new MockSources();
        auction = address(new MockBids());
        hook = new EligibilityHook(sources, sources, sources, address(this));
        hook.register(auction, _rules());
        sources.setEpoch(SCORE_EPOCH + 1);
        (alpha, alphaKey) = makeAddrAndKey('alpha');
        (wallet, walletKey) = makeAddrAndKey('wallet');
        _provider('alpha', alpha, 1);
        _listAccounts('alpha', alpha, wallet);
        _consent('alpha', alpha, alphaKey);
        _consent('alpha', wallet, walletKey);
    }

    function test_supportsInterface() public view {
        assertTrue(hook.supportsInterface(type(IERC165).interfaceId));
        assertTrue(hook.supportsInterface(type(IValidationHook).interfaceId));
        assertTrue(hook.supportsInterface(type(IEligibilityHook).interfaceId));
        assertFalse(hook.supportsInterface(bytes4(keccak256('not_supported'))));
    }

    function test_register_isOwnerOnlyOnceAndNeedsACap() public {
        IEligibilityHook.Rules memory rules = _rules();
        vm.prank(alpha);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alpha));
        hook.register(makeAddr('other'), rules);

        vm.expectRevert(EligibilityHook.InvalidRegistration.selector);
        hook.register(auction, rules);

        rules.cap = 0;
        vm.expectRevert(EligibilityHook.InvalidRegistration.selector);
        hook.register(makeAddr('other'), rules);

        // a minimum bid above the cap would make every bid impossible
        rules.cap = 1;
        rules.minBid = 2;
        vm.expectRevert(EligibilityHook.InvalidRegistration.selector);
        hook.register(makeAddr('other'), rules);
        assertEq(hook.rulesOf(auction).intent, INTENT);
        assertEq(hook.rulesOf(auction).cap, CAP);
    }

    function test_validate_acceptsTheProviderAndItsOtherAccount() public {
        _validate(alpha, alpha, 'alpha', 1 ether);
        _validate(alpha, wallet, 'alpha', 2 ether);
        assertEq(_committed(auction, alpha), 3 ether);
        assertEq(hook.committedByCluster(auction, 1), 3 ether);
    }

    function test_validate_whenTheCallerIsNotARegisteredAuction_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.UnknownAuction.selector, address(this)));
        hook.validate(0, 1, alpha, alpha, abi.encode('alpha'));
    }

    function test_validate_whenTheOwnerDoesNotHoldTheName_reverts() public {
        address mallory = makeAddr('mallory');
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.NotLiveProvider.selector, mallory));
        _validate(mallory, mallory, 'alpha', 1);
    }

    function test_validate_whenStillInProbation_reverts() public {
        sources.setMember(alpha, SCORE_EPOCH + 1 - PROBATION + 1, 1);
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.InProbation.selector, SCORE_EPOCH + 2));
        _validate(alpha, alpha, 'alpha', 1);

        sources.setEpoch(SCORE_EPOCH + 2);
        _validate(alpha, alpha, 'alpha', 1);
    }

    function test_validate_whenBelowTheFloorInTheScoreEpoch_reverts() public {
        sources.setEligible(alpha, SCORE_EPOCH, false);
        sources.setEligible(alpha, SCORE_EPOCH + 1, true);
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.NotEligible.selector, alpha));
        _validate(alpha, alpha, 'alpha', 1);
    }

    function test_validate_whenTheSenderIsNotListed_reverts() public {
        address other = makeAddr('other');
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.AccountNotListed.selector, other));
        _validate(alpha, other, 'alpha', 1);
    }

    function test_validate_whenTheConsentIsSignedByAnotherKey_reverts() public {
        _consent('alpha', wallet, alphaKey);
        _expectNoConsent(wallet, Ensip28Verifier.Reason.SignatureMismatch);
        _validate(alpha, wallet, 'alpha', 1);
    }

    function test_validate_whenTheConsentHasExpired_reverts() public {
        vm.warp(block.timestamp + 31 days);
        _expectNoConsent(alpha, Ensip28Verifier.Reason.Expired);
        _validate(alpha, alpha, 'alpha', 1);
    }

    function test_validate_whenThereIsNoProof_reverts() public {
        sources.setData(_proofKey('alpha', wallet), '');
        _expectNoConsent(wallet, Ensip28Verifier.Reason.NoRecord);
        _validate(alpha, wallet, 'alpha', 1);
    }

    /// @dev A consent given for another chain does not count here
    function test_validate_whenTheConsentIsForAnotherChain_reverts() public {
        bytes32 hash = Ensip28Verifier.consentHash(
            block.chainid, keccak256('alpha'), block.chainid + 1, wallet, block.timestamp + 30 days
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(walletKey, hash);
        sources.setData(_proofKey('alpha', wallet), abi.encode(block.timestamp + 30 days, abi.encodePacked(r, s, v)));
        _expectNoConsent(wallet, Ensip28Verifier.Reason.SignatureMismatch);
        _validate(alpha, wallet, 'alpha', 1);
    }

    function testFuzz_validate_capsWhatAProviderCommits(uint128 first, uint128 second) public {
        first = uint128(bound(first, 0, CAP));
        second = uint128(bound(second, 0, type(uint128).max - CAP));
        _validate(alpha, alpha, 'alpha', first);
        if (uint256(first) + second > CAP) {
            vm.expectRevert(abi.encodeWithSelector(EligibilityHook.CapExceeded.selector, uint256(first) + second, CAP));
        }
        _validate(alpha, alpha, 'alpha', second);
    }

    function test_validate_capsAClusterAsAWhole() public {
        (address beta, uint256 betaKey) = makeAddrAndKey('beta');
        _provider('beta', beta, 1);
        _listAccounts('beta', beta, beta);
        _consent('beta', beta, betaKey);

        _validate(alpha, alpha, 'alpha', CAP - 1);
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.ClusterCapExceeded.selector, uint256(CAP) + 1, CAP));
        _validate(beta, beta, 'beta', 2);
        _validate(beta, beta, 'beta', 1);

        // another auction counts on its own
        address next = address(new MockBids());
        hook.register(next, _rules());
        vm.prank(next);
        hook.validate(0, CAP, beta, beta, abi.encode('beta'));
    }

    /// @dev A provider that moves to another cluster keeps its own count
    function test_validate_capsAProviderThatChangesCluster() public {
        _validate(alpha, alpha, 'alpha', CAP);
        sources.setMember(alpha, 1, 2);
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.CapExceeded.selector, uint256(CAP) + 1, CAP));
        _validate(alpha, alpha, 'alpha', 1);
    }

    function test_auctionBidsPassThroughTheHook() public {
        uint256 floor = 1000 << FixedPoint96.RESOLUTION;
        uint256 spacing = 100 << FixedPoint96.RESOLUTION;
        ContinuousClearingAuction real = _auction(floor, spacing);
        hook.register(address(real), _rules());

        // an account that is not the provider's cannot bid for it, and the auction says why
        vm.deal(address(this), 1 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                ValidationHookLib.ValidationHookCallFailed.selector,
                abi.encodeWithSelector(EligibilityHook.AccountNotListed.selector, address(this))
            )
        );
        real.submitBid{value: 1000}(floor + spacing, 1000, alpha, floor, abi.encode('alpha'));

        vm.deal(wallet, 1 ether);
        vm.prank(wallet);
        real.submitBid{value: 1000}(floor + spacing, 1000, alpha, floor, abi.encode('alpha'));
        (uint128 committed, uint128 firstBid) = hook.committedBy(address(real), alpha);
        assertEq(committed, 1000);
        assertEq(firstBid, 1); // bid 0
        assertEq(real.bids(0).owner, alpha);
    }

    /// @dev A real auction that sells for the native currency, with the hook
    function _auction(uint256 floor, uint256 spacing) internal returns (ContinuousClearingAuction real) {
        ERC20Mock token = new ERC20Mock();
        AuctionParameters memory params;
        params = params.withCurrency(address(0)).withFloorPrice(floor).withTickSpacing(spacing);
        params = params.withValidationHook(address(hook)).withTokensRecipient(makeAddr('tokens'));
        params = params.withFundsRecipient(makeAddr('funds')).withStartBlock(block.number);
        params = params.withEndBlock(block.number + 100).withClaimBlock(block.number + 110);
        params = params.withAuctionStepsData(AuctionStepsBuilder.init().addStep(100_000, 100));
        real = new ContinuousClearingAuction(address(token), 1000e18, params, address(0));
        token.mint(address(real), 1000e18);
        real.onTokensReceived();
    }

    /// @dev A dust bid cannot buy an early place in the order of first bids
    function test_validate_whenTheBidIsBelowTheMinimum_reverts() public {
        IEligibilityHook.Rules memory rules = _rules();
        rules.minBid = 1 ether;
        address picky = address(new MockBids());
        hook.register(picky, rules);

        vm.startPrank(picky);
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.BidTooSmall.selector, 1 ether - 1, 1 ether));
        hook.validate(0, 1 ether - 1, alpha, alpha, abi.encode('alpha'));
        (, uint128 firstBid) = hook.committedBy(picky, alpha);
        assertEq(firstBid, 0);

        hook.validate(0, 1 ether, alpha, alpha, abi.encode('alpha'));
        (, firstBid) = hook.committedBy(picky, alpha);
        assertEq(firstBid, 1);
        vm.stopPrank();
    }

    function test_validate_remembersTheFirstBidOfAProvider() public {
        MockBids(auction).setNextBidId(7);
        _validate(alpha, alpha, 'alpha', 1);
        MockBids(auction).setNextBidId(9);
        _validate(alpha, alpha, 'alpha', 1);
        (, uint128 firstBid) = hook.committedBy(auction, alpha);
        assertEq(firstBid, 8);
    }

    function _committed(address auction_, address provider) internal view returns (uint256 amount) {
        (amount,) = hook.committedBy(auction_, provider);
    }

    function _rules() internal pure returns (IEligibilityHook.Rules memory) {
        return IEligibilityHook.Rules({
            intent: INTENT, scoreEpoch: SCORE_EPOCH, probationEpochs: PROBATION, cap: CAP, minBid: 0
        });
    }

    function _provider(string memory label, address provider, uint256 cluster) internal {
        sources.setName(label, provider);
        sources.setMember(provider, 1, cluster);
        sources.setEligible(provider, SCORE_EPOCH, true);
    }

    function _validate(address owner_, address sender, string memory label, uint128 amount) internal {
        vm.prank(auction);
        hook.validate(0, amount, owner_, sender, abi.encode(label));
    }

    function _listKey(string memory label) internal view returns (string memory) {
        return string.concat(label, ':accounts[', Strings.toString(block.chainid), ']');
    }

    function _proofKey(string memory label, address account) internal view returns (string memory) {
        return string.concat(_listKey(label), '[', Strings.toHexString(account), ']');
    }

    function _listAccounts(string memory label, address first, address second) internal {
        sources.setData(_listKey(label), abi.encode(first, second));
    }

    function _consent(string memory label, address account, uint256 key) internal {
        uint256 expiresAt = block.timestamp + 30 days;
        bytes32 hash =
            Ensip28Verifier.consentHash(block.chainid, keccak256(bytes(label)), block.chainid, account, expiresAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        sources.setData(_proofKey(label, account), abi.encode(expiresAt, abi.encodePacked(r, s, v)));
    }

    function _expectNoConsent(address account, Ensip28Verifier.Reason reason) internal {
        vm.expectRevert(abi.encodeWithSelector(EligibilityHook.NoConsent.selector, account, reason));
    }
}
