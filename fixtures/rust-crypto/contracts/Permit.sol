// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract Permit {
    mapping(address => uint256) public nonces;

    function signer(bytes32 digest, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        return ecrecover(digest, v, r, s);
    }

    function recover(bytes32 digest, bytes memory signature) public pure returns (address) {
        return ECDSA.recover(digest, signature);
    }
}
