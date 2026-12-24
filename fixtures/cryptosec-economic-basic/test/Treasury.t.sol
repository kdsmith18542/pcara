// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract TreasuryTest {
    uint256 public feeBps;

    function setFee(uint256 newFee) external {
        feeBps = newFee;
    }

    function reward(uint256 amount, uint256 feeBps_) external pure returns (uint256) {
        return amount / 10_000 * feeBps_;
    }

    function airdrop(address[] calldata recipients) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            payable(recipients[i]).transfer(msg.value);
        }
    }
}
