pragma solidity ^0.8.0;
contract V { mapping(address=>uint) b; address owner; modifier onlyOwner(){require(msg.sender==owner);_;} function w() public onlyOwner { uint a = b[msg.sender]; (bool ok,) = msg.sender.call{value:a}(""); require(ok); b[msg.sender]=0; } }
