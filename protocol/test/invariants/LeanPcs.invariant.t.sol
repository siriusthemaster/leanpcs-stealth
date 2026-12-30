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
    uint256 public squatAttempts;
    uint256 public squatAccepted;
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
        tx_.nonce = FRAMES.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.sender = SENDER;
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = BUILDER.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = BUILDER.frames(address(SWEEP), 1);
        tx_.noteAuths = BUILDER.authorize(tx_, seeds);
        tx_.stealthAuths = BUILDER.authorizeStealth(tx_);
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
        // Re-sign with the original note owners and the payer's current nonce so the replay is
        // rejected by nullifier and note state, not merely by a stale signature or nonce.
        uint256[3] memory m = historyMeta[k];
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(m[0], m[1], m[2]);
        tx_.nonce = FRAMES.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.noteAuths = BUILDER.authorize(tx_, seeds);
        tx_.stealthAuths = BUILDER.authorizeStealth(tx_);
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

    /// @notice A third party copies the statements of an earlier transaction under its own fresh
    ///         gas notes and tries to consume their sweep nullifiers without the stealth keys:
    ///         mode 0 replays the earlier stealth signatures, mode 1 signs with its own key,
    ///         mode 2 claims the nullifiers under its own stealth accounts.
    function squatSweep(uint256 index, uint8 mode, uint256 keySeed) external {
        if (history.length == 0) return;
        SelfFundedStealthFrame.FrameTx memory victim = history[index % history.length];
        uint256 n = victim.statements.length;
        salt += 1;
        FrameTxBuilder.NoteSeed[] memory seeds = _seeds(salt, n, 1 ether);
        for (uint256 i = 0; i < n; i++) {
            vm.deal(address(this), 1 ether);
            FRAMES.depositGasNote{value: 1 ether}(BUILDER.commitmentOf(seeds[i]));
            ghostDeposited += 1 ether;
        }
        (LeanPcsStealthVerifier.SweepStatement[] memory own, bytes32[] memory c, bytes32[] memory nn) =
            BUILDER.statements(n, salt, seeds);
        LeanPcsStealthVerifier.SweepStatement[] memory st = new LeanPcsStealthVerifier.SweepStatement[](n);
        for (uint256 i = 0; i < n; i++) {
            st[i] = LeanPcsStealthVerifier.SweepStatement({
                stealthAccount: mode % 3 == 2 ? own[i].stealthAccount : victim.statements[i].stealthAccount,
                destination: victim.statements[i].destination,
                amount: victim.statements[i].amount,
                stealthId: mode % 3 == 2 ? own[i].stealthId : victim.statements[i].stealthId,
                sweepNullifier: victim.statements[i].sweepNullifier,
                gasNoteCommitment: c[i]
            });
        }
        SelfFundedStealthFrame.FrameTx memory tx_;
        tx_.chainId = block.chainid;
        tx_.nonce = FRAMES.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.sender = address(this);
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = BUILDER.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = BUILDER.frames(address(SWEEP), 1);
        tx_.noteAuths = BUILDER.authorize(tx_, seeds);
        if (mode % 3 == 1) {
            uint256 key = _key(keccak256(abi.encode("squat-key", keySeed)));
            bytes32 digest = FRAMES.stealthAuthDigest(tx_);
            tx_.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](n);
            for (uint256 i = 0; i < n; i++) {
                (uint8 v, bytes32 r, bytes32 sg) = vm.sign(key, digest);
                tx_.stealthAuths[i] = SelfFundedStealthFrame.StealthAuth({v: v, r: r, s: sg});
            }
        } else if (mode % 3 == 2) {
            tx_.stealthAuths = BUILDER.authorizeStealth(tx_);
        } else {
            tx_.stealthAuths = victim.stealthAuths;
        }
        squatAttempts += 1;
        try FRAMES.execute(tx_, 50_000) {
            squatAccepted += 1;
        } catch {}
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

    /// @notice Sweep authorization: a copied statement never executes without its stealth key.
    function invariant_sweepNullifierNeedsStealthKey() public view {
        assertEq(handler.squatAccepted(), 0);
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
        h.squatSweep(1, 0, 1);
        h.squatSweep(1, 1, 2);
        h.squatSweep(1, 2, 3);
        assertEq(h.squatAttempts(), 3);
        assertEq(h.squatAccepted(), 0);
        assertGt(v.consumedGasNoteNullifiers(), 0);
    }
}
