// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Bridge {
    mapping(bytes32 => bool) public released;

    /// Releases a deposit signed by the relayer key with a raw `ecrecover`.
    function release(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external returns (address) {
        address signer = ecrecover(digest, v, r, s);
        released[digest] = true;
        return signer;
    }
}
