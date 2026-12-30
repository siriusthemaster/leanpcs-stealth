// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

/// @dev Re-enters withdrawRefund from its receive hook. The guard must stop it.
contract ReentrantReceiver {
    SelfFundedStealthFrame public immutable FRAMES;
    uint256 public reentryAttempts;
    bool public reentrySucceeded;

    constructor(SelfFundedStealthFrame f) {
        FRAMES = f;
    }

    function pull() external returns (bool ok) {
        try FRAMES.withdrawRefund() returns (uint256) {
            ok = true;
        } catch {
            ok = false;
        }
    }

    receive() external payable {
        reentryAttempts += 1;
        try FRAMES.withdrawRefund() returns (uint256) {
            reentrySucceeded = true;
        } catch {}
    }
}

/// @dev Several senders execute self-funded batches and pull refunds in arbitrary order.
///      Ghost accounting is kept per sender so isolation can be asserted exactly.
contract RefundHandler is Test {
    uint256 public constant SENDERS = 3;

    LeanPcsStealthVerifier public immutable VERIFIER;
    SelfFundedStealthFrame public immutable FRAMES;
    FrameTxBuilder public immutable BUILDER;
    SweepTarget public immutable SWEEP;

    mapping(address => uint256) public ghostCredit;
    mapping(address => uint256) public ghostWithdrawn;
    uint256 public ghostDeposited;
    uint256 public ghostRefundedTotal;
    uint256 public salt;

    uint256 public executions;
    uint256 public withdrawals;
    /// @notice Counts of observed violations. Every one must stay zero.
    uint256 public crossSenderLeaks;
    uint256 public refundFormulaViolations;
    uint256 public revertChangedRefund;
    uint256 public payoutMismatches;

    constructor(LeanPcsStealthVerifier v, SelfFundedStealthFrame f, FrameTxBuilder b, SweepTarget s) {
        VERIFIER = v;
        FRAMES = f;
        BUILDER = b;
        SWEEP = s;
    }

    function senderAt(uint256 i) public pure returns (address) {
        return address(uint160(0x5E00 + (i % SENDERS)));
    }

    function _build(address sender, uint256 n, uint256 noteValue)
        internal
        returns (SelfFundedStealthFrame.FrameTx memory tx_)
    {
        salt += 1;
        FrameTxBuilder.NoteSeed[] memory seeds = new FrameTxBuilder.NoteSeed[](n);
        for (uint256 i = 0; i < n; i++) {
            seeds[i] = FrameTxBuilder.NoteSeed({
                ownerKey: 0xC000 + i + 1,
                salt: keccak256(abi.encode("r-secret", salt, i)),
                value: noteValue
            });
            vm.deal(address(this), noteValue);
            FRAMES.depositGasNote{value: noteValue}(BUILDER.commitmentOf(seeds[i]));
            ghostDeposited += noteValue;
        }
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
            BUILDER.statements(n, salt, seeds);
        tx_.chainId = block.chainid;
        tx_.nonce = FRAMES.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.sender = sender;
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = BUILDER.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = BUILDER.frames(address(SWEEP), 1);
        tx_.noteAuths = BUILDER.authorize(tx_, seeds);
        tx_.stealthAuths = BUILDER.authorizeStealth(tx_);
    }

    function executeFor(uint8 who, uint8 nRaw, uint96 valueRaw, uint32 gasUsed, bool sweepFails) external {
        address sender = senderAt(who);
        uint256 n = bound(nRaw, 1, 8);
        uint256 noteValue = bound(valueRaw, 0.01 ether, 3 ether);
        SelfFundedStealthFrame.FrameTx memory tx_ = _build(sender, n, noteValue);

        uint256[3] memory before_;
        for (uint256 i = 0; i < SENDERS; i++) {
            before_[i] = FRAMES.refundCredit(senderAt(i));
        }
        SWEEP.setRevert(sweepFails);
        try FRAMES.execute(tx_, gasUsed) returns (SelfFundedStealthFrame.ExecutionResult memory r) {
            executions += 1;
            uint256 totalValue = n * noteValue;
            // Refund formula: unused balance equals deposited minus charged, whether or not the sweep reverted.
            if (r.refundedToNotes != totalValue - r.chargedCost) refundFormulaViolations += 1;
            if (r.sweepReverted != sweepFails) revertChangedRefund += 1;
            ghostCredit[sender] += r.refundedToNotes;
            ghostRefundedTotal += r.refundedToNotes;
            for (uint256 i = 0; i < SENDERS; i++) {
                address other = senderAt(i);
                if (other != sender && FRAMES.refundCredit(other) != before_[i]) crossSenderLeaks += 1;
            }
        } catch {}
        SWEEP.setRevert(false);
    }

    function withdrawFor(uint8 who) external {
        address sender = senderAt(who);
        uint256 credit = FRAMES.refundCredit(sender);
        uint256[3] memory before_;
        for (uint256 i = 0; i < SENDERS; i++) {
            before_[i] = FRAMES.refundCredit(senderAt(i));
        }
        uint256 balBefore = sender.balance;
        vm.prank(sender);
        try FRAMES.withdrawRefund() returns (uint256 amount) {
            withdrawals += 1;
            if (amount != credit || sender.balance != balBefore + amount) payoutMismatches += 1;
            ghostWithdrawn[sender] += amount;
            ghostCredit[sender] -= amount;
            for (uint256 i = 0; i < SENDERS; i++) {
                address other = senderAt(i);
                if (other != sender && FRAMES.refundCredit(other) != before_[i]) crossSenderLeaks += 1;
            }
        } catch {
            // Only a zero credit may fail.
            if (credit != 0) payoutMismatches += 1;
        }
    }

    function withdrawnTotal() external view returns (uint256 t) {
        for (uint256 i = 0; i < SENDERS; i++) {
            t += ghostWithdrawn[senderAt(i)];
        }
    }
}

contract RefundIsolationInvariantTest is StdInvariant, Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    FrameTxBuilder internal builder;
    SweepTarget internal sweep;
    RefundHandler internal handler;

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        builder = new FrameTxBuilder(verifier, frames);
        sweep = new SweepTarget();
        handler = new RefundHandler(verifier, frames, builder, sweep);
        vm.coinbase(address(0xC01));
        targetContract(address(handler));
    }

    /// @notice Each sender's on-chain credit equals the refunds attributed to that sender minus its withdrawals.
    function invariant_perSenderCreditMatchesGhost() public view {
        uint256 sum;
        for (uint256 i = 0; i < handler.SENDERS(); i++) {
            address s = handler.senderAt(i);
            assertEq(frames.refundCredit(s), handler.ghostCredit(s));
            sum += frames.refundCredit(s);
        }
        assertEq(sum, frames.totalRefundCredit());
    }

    /// @notice Refunds are never created or lost: total refunded equals credits plus withdrawals.
    function invariant_refundsAreConserved() public view {
        assertEq(frames.totalRefunded(), handler.ghostRefundedTotal());
        assertEq(frames.totalRefunded(), frames.totalRefundCredit() + handler.withdrawnTotal());
        assertEq(frames.totalDeposited(), handler.ghostDeposited());
        assertEq(address(frames).balance, frames.totalRemaining() + frames.totalRefundCredit());
        assertTrue(frames.conserved());
    }

    /// @notice Acting for one sender never moves another sender's credit.
    function invariant_noCrossSenderLeak() public view {
        assertEq(handler.crossSenderLeaks(), 0);
    }

    /// @notice A reverted sweep never changes the refund: refund is deposited minus charged in both cases.
    function invariant_refundIndependentOfSweepOutcome() public view {
        assertEq(handler.refundFormulaViolations(), 0);
        assertEq(handler.revertChangedRefund(), 0);
    }

    /// @notice Withdrawals pay exactly the credit, and only an empty credit can fail.
    function invariant_withdrawalsPayExactCredit() public view {
        assertEq(handler.payoutMismatches(), 0);
    }
}

contract RefundIsolationUnitTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    FrameTxBuilder internal builder;
    SweepTarget internal sweep;
    RefundHandler internal handler;

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        builder = new FrameTxBuilder(verifier, frames);
        sweep = new SweepTarget();
        handler = new RefundHandler(verifier, frames, builder, sweep);
        vm.coinbase(address(0xC01));
    }

    function test_twoSendersKeepSeparateCredits() public {
        handler.executeFor(0, 2, 1 ether, 60_000, false);
        handler.executeFor(1, 3, 2 ether, 60_000, true);
        address a = handler.senderAt(0);
        address b = handler.senderAt(1);
        assertGt(frames.refundCredit(a), 0);
        assertGt(frames.refundCredit(b), 0);
        assertEq(frames.refundCredit(handler.senderAt(2)), 0);
        uint256 creditB = frames.refundCredit(b);
        handler.withdrawFor(0);
        assertEq(frames.refundCredit(a), 0);
        assertEq(frames.refundCredit(b), creditB);
        assertEq(handler.crossSenderLeaks(), 0);
        assertEq(handler.refundFormulaViolations(), 0);
        assertTrue(frames.conserved());
    }

    function test_secondWithdrawFailsAndMovesNothing() public {
        handler.executeFor(0, 1, 1 ether, 60_000, false);
        handler.withdrawFor(0);
        uint256 bal = address(frames).balance;
        handler.withdrawFor(0);
        assertEq(address(frames).balance, bal);
        assertEq(handler.payoutMismatches(), 0);
        assertEq(handler.withdrawals(), 1);
    }

    function test_reentrantReceiverCannotDoubleWithdraw() public {
        ReentrantReceiver evil = new ReentrantReceiver(frames);
        // Build a batch whose sender is the attacker contract.
        FrameTxBuilder.NoteSeed[] memory seeds = new FrameTxBuilder.NoteSeed[](1);
        seeds[0] = FrameTxBuilder.NoteSeed({ownerKey: 0xE001, salt: keccak256("evil-secret"), value: 1 ether});
        vm.deal(address(this), 1 ether);
        frames.depositGasNote{value: 1 ether}(builder.commitmentOf(seeds[0]));
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
            builder.statements(1, 777, seeds);
        SelfFundedStealthFrame.FrameTx memory tx_;
        tx_.chainId = block.chainid;
        tx_.nonce = 0;
        tx_.sender = address(evil);
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = builder.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = builder.frames(address(sweep), 1);
        tx_.noteAuths = builder.authorize(tx_, seeds);
        tx_.stealthAuths = builder.authorizeStealth(tx_);
        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(tx_, 60_000);
        uint256 credit = frames.refundCredit(address(evil));
        assertEq(credit, r.refundedToNotes);
        assertGt(credit, 0);

        // The receive hook swallows the inner revert, so the outer pull pays once and the re-entry fails.
        bool ok = evil.pull();
        assertTrue(ok);
        assertEq(evil.reentryAttempts(), 1);
        assertFalse(evil.reentrySucceeded());
        assertEq(frames.refundCredit(address(evil)), 0);
        assertEq(address(evil).balance, credit);
        assertTrue(frames.conserved());
    }
}
