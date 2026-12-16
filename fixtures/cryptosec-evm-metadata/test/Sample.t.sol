// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../src/Sample.sol";

contract SampleTest {
    function testSetValue() external {
        Sample sample = new Sample();
        sample.setValue(7);
    }
}
