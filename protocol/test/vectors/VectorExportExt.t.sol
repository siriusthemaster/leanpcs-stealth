// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

/// @dev Extended parity vectors (sizes around the MAX_BATCH=8 and 16 boundaries, odd Merkle promotion
///      shapes) consumed by sdk/test/parity-ext.test.ts. Also prints the intermediate batch and gas-note
///      roots. Run: forge test --match-contract VectorExportExt -vv | grep -E '^\s+(VECTOR|[a-zA-Z]+ )' > sdk/vectors/solidity-parity-ext.txt
contract VectorExportExt is Test {
    function test_exportExtVectors() public {
        LeanPcsStealthVerifier v = new LeanPcsStealthVerifier();
        SelfFundedStealthFrame f = new SelfFundedStealthFrame(v);
        FrameTxBuilder b = new FrameTxBuilder(v, f);
        SweepTarget s = new SweepTarget();
        s;
        uint256[7] memory sizes = [uint256(2), 4, 5, 7, 8, 9, 16];
        for (uint256 k = 0; k < sizes.length; k++) {
            uint256 n = sizes[k];
            bytes32[] memory secrets = new bytes32[](n);
            uint256[] memory values = new uint256[](n);
            for (uint256 i = 0; i < n; i++) {
                secrets[i] = keccak256(abi.encode("ext", uint256(902), i));
                values[i] = 1 ether;
            }
            (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
                b.statementsFromSecrets(n, 902, secrets, values, address(this));
            LeanPcsStealthVerifier.ProofReference memory ref = v.deriveProofRef(st, c);
            console2.log("VECTOR n", n);
            console2.log(string.concat("chainid ", vm.toString(block.chainid)));
            console2.log(string.concat("verifier ", vm.toString(address(v))));
            console2.log(string.concat("depositor ", vm.toString(address(this))));
            for (uint256 i = 0; i < n; i++) {
                console2.log(string.concat("secret ", vm.toString(secrets[i])));
                console2.log(string.concat("commitment ", vm.toString(c[i])));
                console2.log(string.concat("noteid ", vm.toString(f.noteId(address(this), c[i]))));
                console2.log(string.concat("nullifier ", vm.toString(nn[i])));
                console2.log(string.concat("stealth ", vm.toString(st[i].stealthAccount)));
                console2.log(string.concat("dest ", vm.toString(st[i].destination)));
                console2.log(string.concat("amount ", vm.toString(st[i].amount)));
                console2.log(string.concat("id ", vm.toString(st[i].stealthId)));
                console2.log(string.concat("sweepnull ", vm.toString(st[i].sweepNullifier)));
            }
            console2.log(string.concat("batchRoot ", vm.toString(v.batchRoot(st))));
            console2.log(string.concat("gasNotesRoot ", vm.toString(v.gasNotesRoot(c))));
            console2.log(string.concat("commitmentRoot ", vm.toString(ref.commitmentRoot)));
            console2.log(string.concat("evalChallenge ", vm.toString(ref.evalChallenge)));
            console2.log(string.concat("openingDigest ", vm.toString(ref.openingDigest)));
        }
    }
}
