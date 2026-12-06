// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @notice The names providers hold
interface IProviderNames {
    /// @param owner The account that should hold the name
    /// @param label The provider's label
    /// @return resolver The resolver of the provider name, zero unless `owner` holds the name now
    /// @return node The namehash of the name
    /// @return name The DNS-encoded name
    function liveProvider(address owner, string calldata label)
        external
        view
        returns (address resolver, bytes32 node, bytes memory name);
}

/// @notice Provider scores, per epoch
interface IScoreBookView {
    function currentEpoch() external view returns (uint64);

    /// @notice Whether `provider` met the score floor for `intent` in `epoch`
    function eligible(address provider, string calldata intent, uint64 epoch) external view returns (bool);
}

/// @notice Provider membership
interface IProviderBookView {
    /// @return status The membership status
    /// @return joinedEpoch The epoch the provider was listed or claimed in
    /// @return bond The provider's bond
    function providerOf(address provider) external view returns (uint8 status, uint64 joinedEpoch, uint128 bond);

    /// @notice The cluster of accounts under one control that `account` is in, zero if none
    function clusterOf(address account) external view returns (uint256);
}

/// @notice ENSIP-10 resolution
interface IExtendedResolver {
    function resolve(bytes calldata name, bytes calldata data) external view returns (bytes memory);
}

/// @notice ENSIP-24 arbitrary data records
interface IDataResolver {
    function data(bytes32 node, string calldata key) external view returns (bytes memory);
}
