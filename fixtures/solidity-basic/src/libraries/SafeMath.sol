// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

uint256 constant MAX_FEE_BPS = 1_000;

library SafeMath {
    error Overflow(uint256 a, uint256 b);

    function add(uint256 a, uint256 b) internal pure returns (uint256 c) {
        unchecked {
            c = a + b;
        }
        if (c < a) revert Overflow(a, b);
    }

    function bps(uint256 amount, uint256 feeBps) internal pure returns (uint256) {
        require(feeBps <= MAX_FEE_BPS, "fee too high");
        return (amount * feeBps) / 10_000;
    }
}
