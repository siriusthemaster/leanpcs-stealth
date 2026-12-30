// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "./helpers/FrameTxBuilder.sol";

contract LeanPcsStealthTest is Test {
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

    function _seeds(uint256 n, uint256 salt, uint256 value) internal pure returns (FrameTxBuilder.NoteSeed[] memory s) {
        s = new FrameTxBuilder.NoteSeed[](n);
        for (uint256 i = 0; i < n; i++) {
            s[i] = FrameTxBuilder.NoteSeed({
                ownerKey: _key(keccak256(abi.encode("owner", salt, i))),
                salt: keccak256(abi.encode("secret", salt, i)),
                value: value
            });
        }
    }

    /// @dev Disposable test key in [1, secp256k1n).
    function _key(bytes32 seed) internal pure returns (uint256) {
        return (uint256(seed) % (0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 - 1)) + 1;
    }

    function _deposit(FrameTxBuilder.NoteSeed[] memory s) internal {
        for (uint256 i = 0; i < s.length; i++) {
            vm.deal(address(this), s[i].value);
            frames.depositGasNote{value: s[i].value}(builder.commitmentOf(s[i]));
        }
    }

    /// @dev Re-sign after mutating any signed field of a transaction built by _tx(n, salt, value).
    function _resign(SelfFundedStealthFrame.FrameTx memory tx_, uint256 n, uint256 salt, uint256 value) internal view {
        tx_.noteAuths = builder.authorize(tx_, _seeds(n, salt, value));
        tx_.stealthAuths = builder.authorizeStealth(tx_);
    }

    function _tx(uint256 n, uint256 salt, uint256 noteValue)
        internal
        returns (SelfFundedStealthFrame.FrameTx memory tx_)
    {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(n, salt, noteValue);
        _deposit(seeds);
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
        tx_.frames = builder.frames(address(sweepTarget), n);
        tx_.noteAuths = builder.authorize(tx_, seeds);
        tx_.stealthAuths = builder.authorizeStealth(tx_);
    }

    // ---------------- verifier ----------------

    function test_proofRefIs96Bytes() public view {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(1, 1, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(1, 1, seeds);
        assertEq(builder.proofRef(st, c).length, 96);
    }

    function test_checkBindingAcceptsCanonicalRef() public view {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(3, 2, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(3, 2, seeds);
        bytes32 root = verifier.checkBinding(builder.proofRef(st, c), st, c);
        LeanPcsStealthVerifier.ProofReference memory ref = verifier.deriveProofRef(st, c);
        assertEq(root, ref.commitmentRoot);
    }

    function test_rejectWrongProofRefLength() public {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(1, 3, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(1, 3, seeds);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BadProofRefLength.selector, 95));
        verifier.checkBinding(new bytes(95), st, c);
    }

    function test_rejectWrongProofRefBinding() public {
        FrameTxBuilder.NoteSeed[] memory seedsA = _seeds(2, 4, 1 ether);
        FrameTxBuilder.NoteSeed[] memory seedsB = _seeds(2, 5, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory a, bytes32[] memory ca,) = builder.statements(2, 4, seedsA);
        (LeanPcsStealthVerifier.SweepStatement[] memory b, bytes32[] memory cb,) = builder.statements(2, 5, seedsB);
        // Reference derived for batch B must not verify batch A.
        bytes memory refB = builder.proofRef(b, cb);
        vm.expectRevert(LeanPcsStealthVerifier.CommitmentRootMismatch.selector);
        verifier.checkBinding(refB, a, ca);
    }

    function test_rejectTamperedChallengeAndOpening() public {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(1, 6, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(1, 6, seeds);
        bytes memory ref = builder.proofRef(st, c);
        ref[40] = bytes1(uint8(ref[40]) ^ 0x01);
        vm.expectRevert(LeanPcsStealthVerifier.EvalChallengeMismatch.selector);
        verifier.checkBinding(ref, st, c);
        ref[40] = bytes1(uint8(ref[40]) ^ 0x01);
        ref[95] = bytes1(uint8(ref[95]) ^ 0x01);
        vm.expectRevert(LeanPcsStealthVerifier.OpeningDigestMismatch.selector);
        verifier.checkBinding(ref, st, c);
    }

    function test_rejectEmptyBatchAndOversizedBatch() public {
        LeanPcsStealthVerifier.SweepStatement[] memory empty = new LeanPcsStealthVerifier.SweepStatement[](0);
        vm.expectRevert(LeanPcsStealthVerifier.EmptyBatch.selector);
        verifier.checkBinding(new bytes(96), empty, new bytes32[](0));

        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(9, 7, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(9, 7, seeds);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.BatchTooLarge.selector, 9));
        verifier.checkBinding(new bytes(96), st, c);
    }

    function test_rejectDuplicateSweepNullifierInBatch() public {
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(2, 8, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(2, 8, seeds);
        st[1].stealthAccount = st[0].stealthAccount;
        st[1].stealthId = st[0].stealthId;
        st[1].sweepNullifier = st[0].sweepNullifier;
        bytes memory ref = builder.proofRef(st, c);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.DuplicateInBatch.selector, st[0].sweepNullifier));
        verifier.checkBinding(ref, st, c);
    }

    function test_onlyRegistrarRegistersConsumer() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(LeanPcsStealthVerifier.NotRegistrar.selector);
        verifier.registerConsumer(address(0xBAD));
    }

    function test_onlyConsumerRecordsNullifiers() public {
        vm.expectRevert(LeanPcsStealthVerifier.NotConsumer.selector);
        verifier.consumeGasNotes(new bytes32[](0));
    }

    // ---------------- frames ----------------

    function test_selfFundedSingleSweepSettles() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 10, 1 ether);
        assertTrue(frames.publicMempoolAdmissible(tx_));
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 50_000);
        assertEq(r.approvedScope, 3);
        assertFalse(r.sweepReverted);
        assertEq(sweepTarget.sweeps(), 1);
        assertTrue(verifier.sweepNullifierUsed(tx_.statements[0].sweepNullifier));
        assertTrue(verifier.gasNoteNullifierUsed(tx_.gasNoteNullifiers[0]));
        assertEq(frames.nonceOf(tx_.noteAuths[0].owner), 1, "payer nonce advanced");
        assertEq(frames.nonceOf(sender), 0, "refund recipient has no nonce role");
        assertTrue(frames.conserved());
        assertEq(address(0xC01).balance, r.chargedCost);
    }

    function test_batchOfEightSweepsSettles() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(8, 11, 1 ether);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 400_000);
        assertFalse(r.sweepReverted);
        assertEq(sweepTarget.sweeps(), 8);
        assertEq(r.sweepsSettled, 8);
        assertTrue(frames.conserved());
    }

    function test_rejectEmptyFrameTarget() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 12, 1 ether);
        tx_.frames[1].target = address(0);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.EmptyTarget.selector, 1));
        frames.approveSelfFunded(tx_);
        tx_.frames[1].target = address(sweepTarget);
        tx_.frames[0].target = address(0);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.EmptyTarget.selector, 0));
        frames.execute(tx_, 50_000);
    }

    function test_rejectDoubleSpendNullifier() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 13, 1 ether);
        frames.execute(tx_, 50_000);
        tx_.nonce = frames.nonceOf(tx_.noteAuths[0].owner);
        _resign(tx_, 1, 13, 1 ether);
        vm.expectRevert(
            abi.encodeWithSelector(LeanPcsStealthVerifier.SweepNullifierSpent.selector, tx_.statements[0].sweepNullifier)
        );
        frames.execute(tx_, 50_000);
    }

    function test_rejectWrongProofRefBindingOnFrame() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 14, 1 ether);
        tx_.proofRef[3] = bytes1(uint8(tx_.proofRef[3]) ^ 0xff);
        vm.expectRevert(LeanPcsStealthVerifier.CommitmentRootMismatch.selector);
        frames.execute(tx_, 50_000);
    }

    function test_rejectInsufficientGasNote() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 15, 1);
        vm.expectPartialRevert(SelfFundedStealthFrame.InsufficientGasNote.selector);
        frames.approveSelfFunded(tx_);
    }

    function test_revertedSweepKeepsSweepNullifierFresh() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 16, 1 ether);
        sweepTarget.setRevert(true);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 50_000);
        assertTrue(r.sweepReverted);
        assertFalse(verifier.sweepNullifierUsed(tx_.statements[0].sweepNullifier));
        assertTrue(verifier.gasNoteNullifierUsed(tx_.gasNoteNullifiers[0]));
        assertTrue(frames.conserved());
    }

    function test_refundIsPullPayment() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 17, 1 ether);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 20_000);
        assertEq(frames.refundCredit(sender), r.refundedToNotes);
        assertGt(r.refundedToNotes, 0);
        vm.prank(sender);
        uint256 got = frames.withdrawRefund();
        assertEq(got, r.refundedToNotes);
        assertEq(sender.balance, got);
        assertTrue(frames.conserved());
    }

    function test_rejectReplayNonce() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 18, 1 ether);
        frames.execute(tx_, 50_000);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.Replay.selector, 1, 0));
        frames.approveSelfFunded(tx_);
    }

    function test_rejectBadLayoutVerifyNotFirst() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 19, 1 ether);
        tx_.frames[0].mode = frames.MODE_SENDER();
        vm.expectRevert(SelfFundedStealthFrame.BadLayout.selector);
        frames.checkFrames(tx_);
    }

    function test_rejectValueOnFrame() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 20, 1 ether);
        tx_.frames[1].value = 1;
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.ValueNotAllowed.selector, 1));
        frames.checkFrames(tx_);
    }

    function test_validationWritesNothing() public {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 21, 1 ether);
        vm.record();
        frames.approveSelfFunded(tx_);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(frames));
        assertGt(reads.length, 0);
        assertEq(writes.length, 0);
        (, bytes32[] memory vwrites) = vm.accesses(address(verifier));
        assertEq(vwrites.length, 0);
    }

    // ---------------- fuzz ----------------

    function testFuzz_bindingRejectsAnyMutation(uint8 word, uint8 bit, uint8 n) public {
        n = uint8(bound(n, 1, 8));
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(n, 30, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(n, 30, seeds);
        bytes memory ref = builder.proofRef(st, c);
        uint256 idx = uint256(word) % 96;
        ref[idx] = bytes1(uint8(ref[idx]) ^ uint8(1 << (bit % 8)));
        try verifier.checkBinding(ref, st, c) returns (bytes32) {
            fail();
        } catch {}
    }

    function testFuzz_canonicalBindingHoldsForBatch(uint8 n, uint256 salt) public view {
        n = uint8(bound(n, 1, 8));
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(n, salt, 1 ether);
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c,) = builder.statements(n, salt, seeds);
        verifier.checkBinding(builder.proofRef(st, c), st, c);
    }

    function testFuzz_gasNoteConservation(uint96 noteValue, uint32 gasUsed, uint64 fee) public {
        noteValue = uint96(bound(noteValue, 0.01 ether, 100 ether));
        fee = uint64(bound(fee, 1, 100 gwei));
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(1, 31, noteValue);
        tx_.maxFeePerGas = fee;
        _resign(tx_, 1, 31, noteValue);
        if (frames.maxCost(tx_) > noteValue) {
            vm.expectPartialRevert(SelfFundedStealthFrame.InsufficientGasNote.selector);
            frames.execute(tx_, gasUsed);
            return;
        }
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, gasUsed);
        assertEq(r.chargedCost + r.refundedToNotes, noteValue);
        assertTrue(frames.conserved());
    }

    function testFuzz_emptyTargetAlwaysRejected(uint8 idx, uint8 n) public {
        n = uint8(bound(n, 1, 4));
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, 32, 10 ether);
        idx = uint8(bound(idx, 0, tx_.frames.length - 1));
        tx_.frames[idx].target = address(0);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.EmptyTarget.selector, idx));
        frames.checkFrames(tx_);
    }
}
