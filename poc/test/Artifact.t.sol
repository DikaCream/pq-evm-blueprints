// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
import "../src/LeanPcs8288Verifier.sol";
interface Vm {
    function readFile(string calldata) external view returns (string memory);
    function parseBytes(string calldata) external pure returns (bytes memory);
    function etch(address, bytes calldata) external;
}
/// Runs the forged proofs against the exact published runtime bytecode
/// (artifacts/leanpcs-8288-128bit.evm-artifact.v1.json runtimeHex), plus a tamper control.
contract ArtifactTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant DEPS = 0xc3c39cad1f05c507b0c16081e445f4e94f88fa8c01d604045c071fd118df82eb;
    event log_named_uint(string, uint256);
    function _v() internal returns (LeanPcs8288Verifier v) {
        v = LeanPcs8288Verifier(address(0x8288A));
        vm.etch(address(v), vm.parseBytes(string.concat("0x", vm.readFile("proofs/artifact-runtime.hex"))));
    }
    function _p(string memory f) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile(f)));
    }
    function _run(uint8 pid, string memory f) internal {
        LeanPcs8288Verifier v = _v();
        bytes memory proof = _p(f);
        uint256 g = gasleft();
        require(v.verify8288BatchProfile(DEPS, 1, pid, proof), "rejected");
        emit log_named_uint("frame gas", g - gasleft());
        proof[proof.length / 2] ^= 0x01; // tamper control
        try v.verify8288BatchProfile(DEPS, 1, pid, proof) returns (bool) { revert("tampered accepted"); } catch {}
    }
    function testToy() public { _run(0, "proofs/toy.hex"); }
    function testMca128() public { _run(1, "proofs/mca.hex"); }
    function testJohnson128() public { _run(2, "proofs/johnson.hex"); }
}
