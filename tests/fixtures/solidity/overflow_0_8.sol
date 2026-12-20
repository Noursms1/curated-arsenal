pragma solidity ^0.8.0;
contract S { mapping(address=>uint256) b; function add(uint256 x) public { b[msg.sender] = b[msg.sender] + x; } }
