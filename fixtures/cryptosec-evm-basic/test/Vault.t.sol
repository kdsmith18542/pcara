// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../src/Vault.sol";

contract VaultTest {
    Vault internal vault;

    function setUp() external {
        vault = new Vault();
    }

    function testDeposit() external payable {
        vault.deposit{value: msg.value}();
    }
}
