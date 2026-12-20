pragma solidity ^0.7.0;
contract V { mapping(address=>uint256) b; function add(uint256 x) public { b[msg.sender] = b[msg.sender] + x; } }
