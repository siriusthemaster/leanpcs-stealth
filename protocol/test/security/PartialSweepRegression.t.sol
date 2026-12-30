// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Regression tests for sweep nullifier consumption in multi-frame batches.
// Author: Sirius (@siriusthemaster)
//
// A batch whose first SENDER frame commits and whose later SENDER frame reverts keeps the first
// frame's effects, so its sweep nullifiers must be consumed. A batch whose first SENDER frame
// reverts committed nothing and stays retryable with a fresh gas note.
// Disposable test keys only.

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract PartialSweepSink {
    uint256 public pings;

    function ping() external {
        pings += 1;
    }
}

contract PartialSweepReverter {
    function ping() external pure {
        revert("sweep failed");
    }
}

contract PartialSweepRegressionTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    PartialSweepSink internal sink;
    PartialSweepReverter internal reverter;

    uint256 internal constant OWNER_KEY = 0xA11CE5;
    uint256 internal constant STEALTH_KEY = 0x57EA01;
    address internal constant SENDER = address(0x5E4D01);

    struct Opening {
        uint256 key;
        bytes32 salt;
        uint256 value;
    }

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        sink = new PartialSweepSink();
        reverter = new PartialSweepReverter();
        vm.coinbase(address(0xC0FFEE));
    }

    // ------------------------------------------------------------------ helpers

    function _note(bytes32 salt) internal pure returns (Opening memory) {
        return Opening({key: OWNER_KEY, salt: salt, value: 1 ether});
    }

    function _deposit(Opening memory o) internal returns (bytes32 c) {
        c = frames.noteCommitment(frames.noteSecret(vm.addr(o.key), o.salt), o.value);
        vm.deal(address(this), o.value);
        frames.depositGasNote{value: o.value}(c);
    }

    /// @dev Canonical sweep nullifier of the stealth output labelled `label`.
    function _sn(bytes32 label) internal view returns (bytes32) {
        return verifier.sweepNullifierFor(vm.addr(STEALTH_KEY), keccak256(abi.encode("partial-sweep-id", label)));
    }

    function _tx(Opening memory o, bytes32 label, address[] memory targets)
        internal
        view
        returns (SelfFundedStealthFrame.FrameTx memory t)
    {
        bytes32 secret = frames.noteSecret(vm.addr(o.key), o.salt);
        bytes32 c = frames.noteCommitment(secret, o.value);
        t.chainId = block.chainid;
        t.nonce = frames.nonceOf(vm.addr(o.key));
        t.sender = SENDER;
        t.maxFeePerGas = 1 gwei;
        t.statements = new LeanPcsStealthVerifier.SweepStatement[](1);
        t.statements[0] = LeanPcsStealthVerifier.SweepStatement({
            stealthAccount: vm.addr(STEALTH_KEY),
            destination: address(0xDE5701),
            amount: 1 ether,
            stealthId: keccak256(abi.encode("partial-sweep-id", label)),
            sweepNullifier: _sn(label),
            gasNoteCommitment: c
        });
        t.gasNoteCommitments = new bytes32[](1);
        t.gasNoteCommitments[0] = c;
        t.gasNoteNullifiers = new bytes32[](1);
        t.gasNoteNullifiers[0] = frames.noteNullifier(secret, frames.noteId(address(this), c));
        t.proofRef = verifier.encodeProofRef(verifier.deriveProofRef(t.statements, t.gasNoteCommitments));
        t.frames = new SelfFundedStealthFrame.Frame[](targets.length + 1);
        t.frames[0] =
            SelfFundedStealthFrame.Frame({mode: 1, flags: 3, target: address(frames), gasLimit: 100_000, value: 0, data: ""});
        for (uint256 i = 0; i < targets.length; i++) {
            t.frames[i + 1] = SelfFundedStealthFrame.Frame({
                mode: 2,
                flags: 0,
                target: targets[i],
                gasLimit: 100_000,
                value: 0,
                data: abi.encodeCall(PartialSweepSink.ping, ())
            });
        }
    }

    function _sign(SelfFundedStealthFrame.FrameTx memory t, Opening memory o) internal view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(o.key, frames.frameTxDigest(t));
        t.noteAuths = new SelfFundedStealthFrame.NoteAuth[](1);
        t.noteAuths[0] = SelfFundedStealthFrame.NoteAuth({
            owner: vm.addr(o.key), salt: o.salt, value: o.value, depositor: address(this), v: v, r: r, s: s
        });
        (v, r, s) = vm.sign(STEALTH_KEY, frames.stealthAuthDigest(t));
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](1);
        t.stealthAuths[0] = SelfFundedStealthFrame.StealthAuth({v: v, r: r, s: s});
    }

    function _one(address a) internal pure returns (address[] memory t) {
        t = new address[](1);
        t[0] = a;
    }

    function _two(address a, address b) internal pure returns (address[] memory t) {
        t = new address[](2);
        t[0] = a;
        t[1] = b;
    }

    function _spent(bytes32 c) internal view returns (bool spent) {
        (,, spent) = frames.notes(frames.noteId(address(this), c));
    }

    // ------------------------------------------------------------------ tests

    /// First SENDER frame commits, second reverts: the committed statement must be consumed, and
    /// executing it again with a fresh gas note must fail.
    function test_partialSweepFailureConsumesSweepNullifier() public {
        Opening memory o = _note("partial");
        _deposit(o);
        bytes32 label = keccak256("partial-sweep");
        bytes32 sn = _sn(label);
        SelfFundedStealthFrame.FrameTx memory t = _tx(o, label, _two(address(sink), address(reverter)));
        _sign(t, o);

        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(t, 50_000);
        assertTrue(r.sweepReverted, "second frame reverted");
        assertEq(sink.pings(), 1, "first frame committed");
        assertTrue(verifier.sweepNullifierUsed(sn), "committed statement is consumed");

        Opening memory o2 = _note("partial-retry");
        _deposit(o2);
        SelfFundedStealthFrame.FrameTx memory t2 = _tx(o2, label, _one(address(sink)));
        _sign(t2, o2);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.SweepNullifierSpent.selector, sn));
        frames.execute(t2, 50_000);
        assertEq(sink.pings(), 1, "no second sweep");
    }

    /// First SENDER frame reverts: nothing committed, so the statement stays retryable.
    function test_firstSweepFailureKeepsNullifierFresh() public {
        Opening memory o = _note("first-fails");
        _deposit(o);
        bytes32 label = keccak256("first-fails");
        bytes32 sn = _sn(label);
        SelfFundedStealthFrame.FrameTx memory t = _tx(o, label, _two(address(reverter), address(sink)));
        _sign(t, o);

        SelfFundedStealthFrame.ExecutionResult memory r = frames.execute(t, 50_000);
        assertTrue(r.sweepReverted);
        assertEq(sink.pings(), 0, "break at first failure, nothing committed");
        assertFalse(verifier.sweepNullifierUsed(sn), "retryable");
        assertTrue(_spent(t.gasNoteCommitments[0]), "gas still paid");

        Opening memory o2 = _note("first-fails-retry");
        _deposit(o2);
        SelfFundedStealthFrame.FrameTx memory t2 = _tx(o2, label, _one(address(sink)));
        _sign(t2, o2);
        r = frames.execute(t2, 50_000);
        assertFalse(r.sweepReverted);
        assertTrue(verifier.sweepNullifierUsed(sn));
        assertTrue(frames.conserved());
    }
}
