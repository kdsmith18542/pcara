// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Bridge} from "../src/Bridge.sol";

contract BridgeTest {
    function testDeploy() public {
        new Bridge();
    }
}
