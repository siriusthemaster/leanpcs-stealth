// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

/// @notice Batch-of-16 boundary tests. MAX_BATCH is 8 statements and MAX_FRAMES is 16 frames, so 16
///         sits on the frame limit and double the statement limit.
contract BatchBoundaryTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    FrameTxBuilder internal builder;
    SweepTarget internal sweepTarget;
    address internal sender = address(0x5E4D);

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        builder = new FrameTxBuilder(verifier, frames);
        sweepTarget = new SweepTarget();
        vm.coinbase(address(0xC01));
    }

    function _tx(uint256 n, uint256 salt, uint256 senderFrames)
        internal
        returns (SelfFundedStealthFrame.FrameTx memory tx_)
    {
        FrameTxBuilder.NoteSeed[] memory seeds = new FrameTxBuilder.NoteSeed[](n);
        for (uint256 i = 0; i < n; i++) {
            seeds[i] = FrameTxBuilder.NoteSeed({
                ownerKey: 0xB000 + i + 1,
                salt: keccak256(abi.encode("bb-secret", salt, i)),
                value: 1 ether
            });
            vm.deal(address(this), 1 ether);
            frames.depositGasNote{value: 1 ether}(builder.commitmentOf(seeds[i]));
        }
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
            builder.statements(n, salt, seeds);
        tx_.chainId = block.chainid;
        tx_.nonce = frames.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.sender = sender;
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = builder.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = builder.frames(address(sweepTarget), senderFrames);
        tx_.noteAuths = builder.authorize(tx_, seeds);
        tx_.stealthAuths = builder.authorizeStealth(tx_);
    }

    // ---- statement count boundary ----

    function test_batchOfEightIsAccepted() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 1, 1);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 100_000);
        assertEq(r.sweepsSettled, 8);
        assertFalse(r.sweepReverted);
        assertTrue(frames.conserved());
    }

    function test_batchOfNineIsRejected() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(9, 2, 1);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BatchTooLarge.selector, 9));
        frames.execute(tx_, 100_000);
    }

    function test_batchOfSixteenIsRejectedEvenWithCanonicalProofRef() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(16, 3, 1);
        // The proof reference binds all 16 statements correctly, so only the cap rejects it.
        LeanPcsStealthVerifier.ProofReference memory ref =
            verifier.deriveProofRef(tx_.statements, tx_.gasNoteCommitments);
        assertEq(keccak256(verifier.encodeProofRef(ref)), keccak256(tx_.proofRef));
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BatchTooLarge.selector, 16));
        verifier.checkBinding(tx_.proofRef, tx_.statements, tx_.gasNoteCommitments);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BatchTooLarge.selector, 16));
        frames.execute(tx_, 100_000);
    }

    function test_rejectedSixteenLeavesStateUntouched() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(16, 4, 1);
        uint256 deposited = frames.totalDeposited();
        vm.expectRevert();
        frames.execute(tx_, 100_000);
        assertEq(frames.nonceOf(vm.addr(0xB001)), 0);
        assertEq(frames.totalDeposited(), deposited);
        assertEq(frames.totalRemaining(), deposited);
        assertEq(frames.totalCharged(), 0);
        assertEq(verifier.consumedGasNoteNullifiers(), 0);
        assertEq(verifier.consumedSweepNullifiers(), 0);
        assertTrue(frames.conserved());
    }

    function test_sixteenSweepsAsTwoBatchesOfEight() public {
        for (uint256 b = 0; b < 2; b++) {
            SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 10 + b, 1);
            SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 100_000);
            assertEq(r.sweepsSettled, 8);
        }
        assertEq(frames.settledSweeps(), 16);
        assertEq(verifier.consumedSweepNullifiers(), 16);
        assertEq(verifier.consumedGasNoteNullifiers(), 16);
        assertEq(verifier.verifiedBatches(), 2);
        assertEq(frames.nonceOf(vm.addr(0xB001)), 2, "payer nonce");
        assertEq(frames.nonceOf(sender), 0);
        assertTrue(frames.conserved());
    }

    function test_sixteenthStatementDuplicateNullifierRejected() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 5, 1);
        tx_.statements[7].stealthAccount = tx_.statements[0].stealthAccount;
        tx_.statements[7].stealthId = tx_.statements[0].stealthId;
        tx_.statements[7].sweepNullifier = tx_.statements[0].sweepNullifier;
        tx_.proofRef = builder.proofRef(tx_.statements, tx_.gasNoteCommitments);
        vm.expectRevert(
            abi.encodeWithSelector(LeanPcsStealthVerifier.DuplicateInBatch.selector, tx_.statements[0].sweepNullifier)
        );
        frames.execute(tx_, 100_000);
    }

    // ---- frame count boundary (MAX_FRAMES = 16) ----

    function test_sixteenFramesAccepted() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 6, 14);
        assertEq(tx_.frames.length, 16);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 400_000);
        assertEq(r.sweepsSettled, 8);
        assertEq(sweepTarget.sweeps(), 14);
        assertTrue(frames.conserved());
    }

    function test_seventeenFramesRejected() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 7, 15);
        assertEq(tx_.frames.length, 17);
        vm.expectRevert(SelfFundedStealthFrame.BadFrameCount.selector);
        frames.execute(tx_, 400_000);
    }

    function test_oneAndTwoFramesRejected() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 8, 1);
        SelfFundedStealthFrame.Frame[] memory two = new SelfFundedStealthFrame.Frame[](1);
        two[0] = tx_.frames[0];
        tx_.frames = two;
        vm.expectRevert(SelfFundedStealthFrame.BadFrameCount.selector);
        frames.execute(tx_, 100_000);
    }

    function test_sixteenFramesLastSenderRevertStillChargesGas() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 9, 14);
        sweepTarget.setRevert(true);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 400_000);
        assertTrue(r.sweepReverted);
        assertGt(r.chargedCost, 0);
        assertEq(verifier.consumedSweepNullifiers(), 0);
        assertEq(verifier.consumedGasNoteNullifiers(), 8);
        assertTrue(frames.conserved());
    }

    // ---- fuzz ----

    /// @dev Any batch size 1..16: accepted iff size <= MAX_BATCH, state is conserved either way.
    function testFuzz_batchSizeBoundary(uint8 nRaw, uint32 gasUsed) public {
        uint256 n = bound(nRaw, 1, 16);
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, 100 + n, 1);
        if (n > verifier.MAX_BATCH()) {
            vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BatchTooLarge.selector, n));
            frames.execute(tx_, gasUsed);
            assertEq(verifier.consumedGasNoteNullifiers(), 0);
        } else {
            SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, gasUsed);
            assertEq(r.sweepsSettled, n);
            assertEq(verifier.consumedGasNoteNullifiers(), n);
        }
        assertTrue(frames.conserved());
    }

    /// @dev Frame count 3..20 around MAX_FRAMES, with 4 statements.
    function testFuzz_frameCountBoundary(uint8 senderRaw) public {
        uint256 senderFrames = bound(senderRaw, 1, 18);
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(4, 200 + senderFrames, senderFrames);
        uint256 total = senderFrames + 2;
        if (total > frames.MAX_FRAMES()) {
            vm.expectRevert(SelfFundedStealthFrame.BadFrameCount.selector);
            frames.execute(tx_, 400_000);
        } else {
            frames.execute(tx_, 400_000);
            assertEq(sweepTarget.sweeps(), senderFrames);
        }
        assertTrue(frames.conserved());
    }

    /// @dev Any single-bit flip in the 96-byte proof reference of a full 8-statement batch is rejected
    ///      and consumes no nullifier.
    function testFuzz_eightBatchProofRefBitFlip(uint8 bitIndex) public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 300, 1);
        uint256 bit = bound(bitIndex, 0, 767);
        bytes memory ref = tx_.proofRef;
        ref[bit / 8] = bytes1(uint8(ref[bit / 8]) ^ uint8(1 << (bit % 8)));
        tx_.proofRef = ref;
        vm.expectRevert();
        frames.execute(tx_, 100_000);
        assertEq(verifier.consumedGasNoteNullifiers(), 0);
    }
}
