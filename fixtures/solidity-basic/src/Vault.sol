// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IVault} from "./interfaces/IVault.sol";
import {SafeMath, MAX_FEE_BPS} from "./libraries/SafeMath.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

error Paused();

contract Vault is IVault, Ownable {
    using SafeMath for uint256;

    enum State { Open, Paused }

    struct Account {
        uint256 balance;
        uint64 lastDeposit;
    }

    uint256 public totalDeposits;
    uint256 public feeBps;
    State public state;
    mapping(address => Account) private accounts;
    address internal immutable treasury;

    modifier whenOpen() {
        if (state != State.Open) revert Paused();
        _;
    }

    constructor(address owner_, address treasury_, uint256 feeBps_) Ownable(owner_) {
        require(feeBps_ <= MAX_FEE_BPS, "fee too high");
        treasury = treasury_;
        feeBps = feeBps_;
    }

    receive() external payable {
        deposit(msg.value);
    }

    fallback() external payable {
        revert Paused();
    }

    function deposit(uint256 amount) public payable whenOpen returns (uint256) {
        uint256 fee = amount.bps(feeBps);
        Account storage account = accounts[msg.sender];
        account.balance = account.balance.add(amount - fee);
        account.lastDeposit = uint64(block.timestamp);
        totalDeposits = totalDeposits.add(amount);
        emit Deposited(msg.sender, amount);
        return account.balance;
    }

    function deposit(uint256 amount, address onBehalfOf) external whenOpen returns (uint256) {
        accounts[onBehalfOf].balance += amount;
        return accounts[onBehalfOf].balance;
    }

    function withdraw(uint256 amount) external {
        Account storage account = accounts[msg.sender];
        require(account.balance >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        account.balance -= amount;
    }

    function balanceOf(address who) external view returns (uint256) {
        return accounts[who].balance;
    }

    function pause() external onlyOwner {
        state = State.Paused;
    }
}
