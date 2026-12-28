// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract SweepTarget {
    uint256 public sweeps;
    bool public shouldRevert;

    function setRevert(bool v) external {
        shouldRevert = v;
    }

    function sweep(address to, uint256 amount) external {
        if (shouldRevert) revert("sweep failed");
        sweeps += to == address(0) ? 0 : amount > 0 ? 1 : 1;
    }
}

/// @dev Builds canonical frame transactions and proof references for tests.
contract FrameTxBuilder {
    LeanPcsStealthVerifier public immutable VERIFIER;
    SelfFundedStealthFrame public immutable FRAMES;

    struct NoteSeed {
        bytes32 secret;
        uint256 value;
    }

    constructor(LeanPcsStealthVerifier v, SelfFundedStealthFrame f) {
        VERIFIER = v;
        FRAMES = f;
    }

    function statements(uint256 n, uint256 salt, NoteSeed[] memory seeds)
        public
        view
        returns (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory commitments, bytes32[] memory nullifiers)
    {
        st = new LeanPcsStealthVerifier.SweepStatement[](n);
        commitments = new bytes32[](n);
        nullifiers = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            commitments[i] = FRAMES.noteCommitment(seeds[i].secret, seeds[i].value);
            nullifiers[i] = FRAMES.noteNullifier(seeds[i].secret);
            st[i] = LeanPcsStealthVerifier.SweepStatement({
                stealthAccount: address(uint160(uint256(keccak256(abi.encode("stealth", salt, i))))),
                destination: address(uint160(uint256(keccak256(abi.encode("dest", salt, i))))),
                amount: 1 ether + i,
                stealthId: keccak256(abi.encode("id", salt, i)),
                sweepNullifier: keccak256(abi.encode("sweep-nullifier", salt, i)),
                gasNoteCommitment: commitments[i]
            });
        }
    }

    function proofRef(LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory commitments)
        public
        view
        returns (bytes memory)
    {
        LeanPcsStealthVerifier.ProofReference memory ref = VERIFIER.deriveProofRef(st, commitments);
        return VERIFIER.encodeProofRef(ref);
    }

    function frames(address sweepTarget, uint256 senderFrames)
        public
        view
        returns (SelfFundedStealthFrame.Frame[] memory fr)
    {
        fr = new SelfFundedStealthFrame.Frame[](senderFrames + 2);
        fr[0] = SelfFundedStealthFrame.Frame({
            mode: FRAMES.MODE_VERIFY(),
            flags: FRAMES.APPROVE_BOTH(),
            target: address(FRAMES),
            gasLimit: 200_000,
            value: 0,
            data: ""
        });
        for (uint256 i = 0; i < senderFrames; i++) {
            fr[i + 1] = SelfFundedStealthFrame.Frame({
                mode: FRAMES.MODE_SENDER(),
                flags: 0,
                target: sweepTarget,
                gasLimit: 100_000,
                value: 0,
                data: abi.encodeCall(SweepTarget.sweep, (address(0xD35), 1 ether))
            });
        }
        fr[senderFrames + 1] = SelfFundedStealthFrame.Frame({
            mode: FRAMES.MODE_DEFAULT(),
            flags: 0,
            target: address(FRAMES),
            gasLimit: 150_000,
            value: 0,
            data: ""
        });
    }
}
