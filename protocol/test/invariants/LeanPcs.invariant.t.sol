// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

contract FrameHandler is Test {
    LeanPcsStealthVerifier public immutable VERIFIER;
    SelfFundedStealthFrame public immutable FRAMES;
    FrameTxBuilder public immutable BUILDER;
    SweepTarget public immutable SWEEP;

    address internal constant SENDER = address(0x5E4D);

    SelfFundedStealthFrame.FrameTx[] internal history;
    /// @dev (salt, n, noteValue) per history entry, so a replay can be re-signed by the note owners.
    uint256[3][] internal historyMeta;
    mapping(bytes32 => uint256) public sweepConsumptions;
    mapping(bytes32 => uint256) public gasNoteConsumptions;

    uint256 public successfulExecutions;
    uint256 public revertedSweeps;
    uint256 public doubleSpendAttempts;
    uint256 public doubleSpendAccepted;
    uint256 public emptyTargetAttempts;
    uint256 public emptyTargetAccepted;
    uint256 public ghostDeposited;
    uint256 public salt;

    constructor(LeanPcsStealthVerifier v, SelfFundedStealthFrame f, FrameTxBuilder b, SweepTarget s) {
        VERIFIER = v;
        FRAMES = f;
        BUILDER = b;
        SWEEP = s;
    }

    function _key(bytes32 seed) internal pure returns (uint256) {
        return (uint256(seed) % (0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 - 1)) + 1;
    }

    function _seeds(uint256 s, uint256 n, uint256 noteValue) internal pure returns (FrameTxBuilder.NoteSeed[] memory seeds) {
        seeds = new FrameTxBuilder.NoteSeed[](n);
        for (uint256 i = 0; i < n; i++) {
            seeds[i] = FrameTxBuilder.NoteSeed({
                ownerKey: _key(keccak256(abi.encode("h-owner", s, i))),
                salt: keccak256(abi.encode("h-secret", s, i)),
                value: noteValue
            });
        }
    }

    function _push(SelfFundedStealthFrame.FrameTx memory tx_, uint256 n, uint256 noteValue) internal {
        history.push(tx_);
        historyMeta.push([salt, n, noteValue]);
    }

    function _build(uint256 n, uint256 noteValue, bool deposit)
        internal
        returns (SelfFundedStealthFrame.FrameTx memory tx_)
    {
        salt += 1;
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(salt, n, noteValue);
        for (uint256 i = 0; i < n; i++) {
            if (deposit) {
                vm.deal(address(this), noteValue);
                FRAMES.depositGasNote{value: noteValue}(BUILDER.commitmentOf(seeds[i]));
                ghostDeposited += noteValue;
            }
        }
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
            BUILDER.statements(n, salt, seeds);
        tx_.chainId = block.chainid;
        tx_.nonce = FRAMES.nonceOf(SENDER);
        tx_.sender = SENDER;
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = BUILDER.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = BUILDER.frames(address(SWEEP), 1);
        tx_.noteAuths = BUILDER.authorize(tx_, seeds);
    }

    function executeBatch(uint8 n, uint96 noteValue, uint32 gasUsed, bool sweepFails) external {
        n = uint8(bound(n, 1, 8));
        noteValue = uint96(bound(noteValue, 0.05 ether, 5 ether));
        SelfFundedStealthFrame.FrameTx memory tx_ = _build(n, noteValue, true);
        SWEEP.setRevert(sweepFails);
        try FRAMES.execute(tx_, gasUsed) returns (SelfFundedStealthFrame.ExecutionResult memory r) {
            successfulExecutions += 1;
            for (uint256 i = 0; i < n; i++) {
                gasNoteConsumptions[tx_.gasNoteNullifiers[i]] += 1;
                if (!r.sweepReverted) sweepConsumptions[tx_.statements[i].sweepNullifier] += 1;
            }
            if (r.sweepReverted) revertedSweeps += 1;
            _push(tx_, n, noteValue);
        } catch {}
        SWEEP.setRevert(false);
    }

    function replayHistory(uint256 index) external {
        if (history.length == 0) return;
        uint256 k = index % history.length;
        SelfFundedStealthFrame.FrameTx memory tx_ = history[k];
        tx_.nonce = FRAMES.nonceOf(SENDER);
        // Re-sign with the original note owners so the replay is rejected by nullifier and note
        // state, not merely by a stale signature.
        uint256[3] memory m = historyMeta[k];
        tx_.noteAuths = BUILDER.authorize(tx_, _seeds(m[0], m[1], m[2]));
        doubleSpendAttempts += 1;
        try FRAMES.execute(tx_, 50_000) {
            doubleSpendAccepted += 1;
        } catch {}
    }

    function emptyTarget(uint8 idx, uint8 n) external {
        n = uint8(bound(n, 1, 3));
        SelfFundedStealthFrame.FrameTx memory tx_ = _build(n, 1 ether, true);
        idx = uint8(bound(idx, 0, tx_.frames.length - 1));
        tx_.frames[idx].target = address(0);
        emptyTargetAttempts += 1;
        try FRAMES.execute(tx_, 50_000) {
            emptyTargetAccepted += 1;
        } catch {}
        _push(tx_, n, 1 ether);
    }

    function withdrawRefunds() external {
        vm.prank(SENDER);
        try FRAMES.withdrawRefund() {} catch {}
    }

    function historyLength() external view returns (uint256) {
        return history.length;
    }

    function historyAt(uint256 i) external view returns (SelfFundedStealthFrame.FrameTx memory) {
        return history[i];
    }
}

contract LeanPcsInvariantTest is StdInvariant, Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    FrameTxBuilder internal builder;
    SweepTarget internal sweep;
    FrameHandler internal handler;

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        builder = new FrameTxBuilder(verifier, frames);
        sweep = new SweepTarget();
        handler = new FrameHandler(verifier, frames, builder, sweep);
        vm.coinbase(address(0xC01));
        vm.deal(SENDER_PLACEHOLDER, 0);
        targetContract(address(handler));
    }

    address internal constant SENDER_PLACEHOLDER = address(0x5E4D);

    /// @notice Nullifier uniqueness: no sweep or gas-note nullifier is consumed more than once,
    ///         and a replay of a settled batch is never accepted.
    function invariant_nullifierUniqueness() public view {
        assertEq(handler.doubleSpendAccepted(), 0);
        uint256 len = handler.historyLength();
        uint256 consumedSweeps;
        for (uint256 i = 0; i < len; i++) {
            SelfFundedStealthFrame.FrameTx memory tx_ = handler.historyAt(i);
            for (uint256 j = 0; j < tx_.statements.length; j++) {
                assertLe(handler.sweepConsumptions(tx_.statements[j].sweepNullifier), 1);
                assertLe(handler.gasNoteConsumptions(tx_.gasNoteNullifiers[j]), 1);
                if (verifier.sweepNullifierUsed(tx_.statements[j].sweepNullifier)) consumedSweeps += 1;
                assertLe(handler.gasNoteConsumptions(tx_.gasNoteNullifiers[j]) == 1 ? 1 : 0, 1);
            }
        }
        assertEq(consumedSweeps, verifier.consumedSweepNullifiers());
    }

    /// @notice Gas-note conservation: deposits equal remaining notes plus charged fees plus refunds,
    ///         and the ETH held equals unspent notes plus unclaimed refund credits.
    function invariant_gasNoteConservation() public view {
        assertEq(
            frames.totalDeposited(),
            frames.totalRemaining() + frames.totalCharged() + frames.totalRefunded()
        );
        assertEq(frames.totalDeposited(), handler.ghostDeposited());
        assertEq(address(frames).balance, frames.totalRemaining() + frames.totalRefundCredit());
        assertTrue(frames.conserved());
    }

    /// @notice Explicit target enforcement: a transaction with any empty frame target never executes.
    function invariant_explicitTargetEnforcement() public view {
        assertEq(handler.emptyTargetAccepted(), 0);
    }
}

contract FrameHandlerSanityTest is Test {
    function test_handlerPathsAreReachable() public {
        LeanPcsStealthVerifier v = new LeanPcsStealthVerifier();
        SelfFundedStealthFrame f = new SelfFundedStealthFrame(v);
        v.registerConsumer(address(f));
        FrameTxBuilder b = new FrameTxBuilder(v, f);
        SweepTarget s = new SweepTarget();
        FrameHandler h = new FrameHandler(v, f, b, s);
        h.executeBatch(3, 1 ether, 60_000, false);
        h.executeBatch(2, 1 ether, 60_000, true);
        assertEq(h.successfulExecutions(), 2);
        assertEq(h.revertedSweeps(), 1);
        h.replayHistory(0);
        h.replayHistory(1);
        assertEq(h.doubleSpendAttempts(), 2);
        assertEq(h.doubleSpendAccepted(), 0);
        h.emptyTarget(1, 2);
        assertEq(h.emptyTargetAttempts(), 1);
        assertEq(h.emptyTargetAccepted(), 0);
        assertGt(v.consumedGasNoteNullifiers(), 0);
    }
}
