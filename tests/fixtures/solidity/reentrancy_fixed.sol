pragma solidity ^0.8.0;
contract S { mapping(address=>uint) b; address owner; modifier onlyOwner(){require(msg.sender==owner);_;} function w() public onlyOwner { uint a = b[msg.sender]; b[msg.sender]=0; (bool ok,) = msg.sender.call{value:a}(""); require(ok); } }
