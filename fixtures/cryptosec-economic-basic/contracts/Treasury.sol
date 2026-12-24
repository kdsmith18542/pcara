// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Treasury {
    uint256 public feeBps;
    uint256 public rewardRate;
    uint256 public quorumPercent;

    function setFee(uint256 newFee) external {
        feeBps = newFee;
    }

    function setQuorum(uint256 newQuorum) external {
        quorumPercent = newQuorum;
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
