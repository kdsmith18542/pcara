// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
    event Deposited(address indexed account, uint256 amount);

    function deposit(uint256 amount) external payable returns (uint256);

    function balanceOf(address account) external view returns (uint256);
}
