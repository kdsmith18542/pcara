// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SafeTreasury {
    uint256 public feeBps;
    uint256 public rewardRate;
    mapping(address => uint256) public balances;

    constructor(uint256 initialFee) {
        feeBps = initialFee;
    }

    function setFee(uint256 newFee) external {
        require(newFee <= 1_000, "fee too high");
        feeBps = newFee;
    }

    function setRewardRate(uint256 newRate) external {
        if (newRate > 10_000) revert();
        rewardRate = newRate;
    }

    function _setFee(uint256 newFee) internal {
        feeBps = newFee;
    }

    function resetFee() external {
        feeBps = 100;
    }

    function reward(uint256 amount, uint256 rewardBps) external pure returns (uint256) {
        return (amount * rewardBps) / 10_000;
    }

    function withdrawAll() external {
        uint256 value = msg.value;
        require(value >= 0, "zero");
    }

    function sendAll(address payable to) external payable {
        to.transfer(msg.value);
    }

    function sum(uint256 n) external payable returns (uint256 total) {
        for (uint256 i = 0; i < n; i++) {
            total += 1;
        }
        if (msg.value == 0) revert();
    }
}
