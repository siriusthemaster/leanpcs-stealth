// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

/// @dev Prints cross-language parity vectors consumed by sdk/test/leanpcs.test.ts, including the
///      note derivations (secret, note id, nullifier), the bound sweep nullifiers and the two
///      signing digests of the canonical frame transaction.
///      Run: forge test --match-contract 'VectorExport$' -vv | grep -E '^\s+(VECTOR|[a-zA-Z]+ )' > sdk/vectors/solidity-parity.txt
contract VectorExport is Test {
    function _key(bytes32 seed) internal pure returns (uint256) {
        return (uint256(seed) % (0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 - 1)) + 1;
    }

    function test_exportVectors() public {
        LeanPcsStealthVerifier v = new LeanPcsStealthVerifier();
        SelfFundedStealthFrame f = new SelfFundedStealthFrame(v);
        FrameTxBuilder b = new FrameTxBuilder(v, f);
        SweepTarget s = new SweepTarget();
        uint256[3] memory sizes = [uint256(1), 3, 8];
        for (uint256 k = 0; k < sizes.length; k++) {
            uint256 n = sizes[k];
            FrameTxBuilder.NoteSeed[] memory seeds = new FrameTxBuilder.NoteSeed[](n);
            for (uint256 i = 0; i < n; i++) {
                seeds[i] = FrameTxBuilder.NoteSeed({
                    ownerKey: _key(keccak256(abi.encode("vector-owner", uint256(901), i))),
                    salt: keccak256(abi.encode("bench", uint256(901), i)),
                    value: 1 ether
                });
            }
            (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
                b.statements(n, 901, seeds);
            LeanPcsStealthVerifier.ProofReference memory ref = v.deriveProofRef(st, c);

            SelfFundedStealthFrame.FrameTx memory t;
            t.chainId = block.chainid;
            t.nonce = k;
            t.sender = address(0x5E4D);
            t.maxFeePerGas = 1 gwei;
            t.proofRef = v.encodeProofRef(ref);
            t.statements = st;
            t.gasNoteCommitments = c;
            t.gasNoteNullifiers = nn;
            t.frames = b.frames(address(s), 1);

            console2.log("VECTOR n", n);
            console2.log(string.concat("chainid ", vm.toString(block.chainid)));
            console2.log(string.concat("verifier ", vm.toString(address(v))));
            console2.log(string.concat("frames ", vm.toString(address(f))));
            console2.log(string.concat("depositor ", vm.toString(address(this))));
            console2.log(string.concat("sweeptarget ", vm.toString(address(s))));
            console2.log(string.concat("sweepdata ", vm.toString(t.frames[1].data)));
            console2.log(string.concat("txnonce ", vm.toString(t.nonce)));
            console2.log(string.concat("txsender ", vm.toString(t.sender)));
            for (uint256 i = 0; i < n; i++) {
                console2.log(string.concat("owner ", vm.toString(vm.addr(seeds[i].ownerKey))));
                console2.log(string.concat("salt ", vm.toString(seeds[i].salt)));
                console2.log(string.concat("secret ", vm.toString(b.secretOf(seeds[i]))));
                console2.log(string.concat("commitment ", vm.toString(c[i])));
                console2.log(string.concat("noteid ", vm.toString(f.noteId(address(this), c[i]))));
                console2.log(string.concat("nullifier ", vm.toString(nn[i])));
                console2.log(string.concat("stealth ", vm.toString(st[i].stealthAccount)));
                console2.log(string.concat("dest ", vm.toString(st[i].destination)));
                console2.log(string.concat("amount ", vm.toString(st[i].amount)));
                console2.log(string.concat("id ", vm.toString(st[i].stealthId)));
                console2.log(string.concat("sweepnull ", vm.toString(st[i].sweepNullifier)));
            }
            console2.log(string.concat("commitmentRoot ", vm.toString(ref.commitmentRoot)));
            console2.log(string.concat("evalChallenge ", vm.toString(ref.evalChallenge)));
            console2.log(string.concat("openingDigest ", vm.toString(ref.openingDigest)));
            console2.log(string.concat("frameTxDigest ", vm.toString(f.frameTxDigest(t))));
            console2.log(string.concat("stealthAuthDigest ", vm.toString(f.stealthAuthDigest(t))));
        }
    }
}
