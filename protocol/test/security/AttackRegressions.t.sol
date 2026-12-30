// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Security attack regression tests asserting exploit scenarios revert.
// Author: Sirius (@siriusthemaster)
//
// Kept with their original attack inputs to assert that they revert.
// Attack scenarios 03 (front-run refund redirection) and 04 (no-receive refund) were removed in favour of
// test/security/HardeningRegressions.t.sol, because they require a signed transaction to be
// meaningful (an unsigned copy is rejected before the property under test is reached).

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract Sink {
    function ping() external {}
}

contract AttackRegressionsTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    Sink internal sink;
    address internal victim = address(0xB1C7);
    address internal attacker = address(0xA77A);

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        sink = new Sink();
        vm.coinbase(address(0xC01));
    }

    function _stmt(bytes32 commitment, bytes32 sweepNullifier)
        internal
        view
        returns (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c)
    {
        bytes32 id = keccak256(abi.encode("any", sweepNullifier));
        st = new LeanPcsStealthVerifier.SweepStatement[](1);
        st[0] = LeanPcsStealthVerifier.SweepStatement({
            stealthAccount: attacker,
            destination: attacker,
            amount: 0,
            stealthId: id,
            sweepNullifier: verifier.sweepNullifierFor(attacker, id),
            gasNoteCommitment: commitment
        });
        c = new bytes32[](1);
        c[0] = commitment;
    }

    function _tx(
        bytes32 commitment,
        bytes32 gasNullifier,
        bytes32 sweepNullifier,
        address sweepTarget,
        bytes memory sweepData,
        uint256 fee
    ) internal view returns (SelfFundedStealthFrame.FrameTx memory t) {
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c) = _stmt(commitment, sweepNullifier);
        LeanPcsStealthVerifier.ProofReference memory ref = verifier.deriveProofRef(st, c);
        bytes32[] memory nn = new bytes32[](1);
        nn[0] = gasNullifier;
        SelfFundedStealthFrame.Frame[] memory fr = new SelfFundedStealthFrame.Frame[](2);
        fr[0] = SelfFundedStealthFrame.Frame({mode: 1, flags: 3, target: address(frames), gasLimit: 0, value: 0, data: ""});
        fr[1] = SelfFundedStealthFrame.Frame({mode: 2, flags: 0, target: sweepTarget, gasLimit: 0, value: 0, data: sweepData});
        t.chainId = block.chainid;
        t.nonce = frames.nonceOf(attacker);
        t.sender = attacker;
        t.maxFeePerGas = fee;
        t.proofRef = verifier.encodeProofRef(ref);
        t.statements = st;
        t.gasNoteCommitments = c;
        t.gasNoteNullifiers = nn;
        t.frames = fr;
    }

    /// Note auth regression: the original exploit, spending a note known only by its public
    /// commitment with a random nullifier and a zero fee, now reverts. The attacker cannot supply a
    /// note opening and owner signature (see HardeningRegression for a forged-signature attempt).
    function test_regression_stealAnyGasNoteReverts() public {
        bytes32 secret = keccak256("victim secret");
        bytes32 commitment = frames.noteCommitment(secret, 5 ether);
        vm.deal(victim, 5 ether);
        vm.prank(victim);
        frames.depositGasNote{value: 5 ether}(commitment);

        SelfFundedStealthFrame.FrameTx memory t =
            _tx(commitment, keccak256("random"), keccak256("sn"), address(sink), abi.encodeCall(Sink.ping, ()), 0);
        vm.prank(attacker);
        vm.expectRevert(SelfFundedStealthFrame.LengthMismatch.selector);
        frames.execute(t, 0);
        assertEq(frames.refundCredit(attacker), 0);
        (,, bool spent) = frames.notes(frames.noteId(victim, commitment));
        assertFalse(spent, "victim note untouched");
    }

    /// Frame target regression: a SENDER frame targeting the verifier is rejected by checkFrames,
    /// so the frame contract can no longer be used to burn other users' nullifiers.
    function test_regression_confusedDeputyReverts() public {
        bytes32 victimSweepNullifier = keccak256("victim sweep nullifier");
        bytes32 victimGasNullifier = keccak256("victim gas nullifier");
        bytes32 myCommitment = frames.noteCommitment(keccak256("attacker"), 1 wei);
        vm.deal(attacker, 1 wei);
        vm.prank(attacker);
        frames.depositGasNote{value: 1 wei}(myCommitment);

        LeanPcsStealthVerifier.SweepStatement[] memory victimSt = new LeanPcsStealthVerifier.SweepStatement[](1);
        victimSt[0].sweepNullifier = victimSweepNullifier;
        bytes32[] memory g = new bytes32[](1);
        g[0] = victimGasNullifier;
        SelfFundedStealthFrame.FrameTx memory t = _tx(
            myCommitment,
            keccak256("mine"),
            keccak256("my sn"),
            address(verifier),
            abi.encodeCall(LeanPcsStealthVerifier.consumeGasNotes, (g)),
            0
        );
        SelfFundedStealthFrame.Frame[] memory fr = new SelfFundedStealthFrame.Frame[](3);
        fr[0] = t.frames[0];
        fr[1] = t.frames[1];
        fr[2] = SelfFundedStealthFrame.Frame({
            mode: 2,
            flags: 0,
            target: address(verifier),
            gasLimit: 0,
            value: 0,
            data: abi.encodeCall(LeanPcsStealthVerifier.consumeSweeps, (new bytes(96), victimSt, g))
        });
        t.frames = fr;
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.ForbiddenTarget.selector, 1));
        frames.execute(t, 0);
        assertFalse(verifier.gasNoteNullifierUsed(victimGasNullifier), "victim gas nullifier fresh");
        assertFalse(verifier.sweepNullifierUsed(victimSweepNullifier), "victim sweep nullifier fresh");
    }
}
