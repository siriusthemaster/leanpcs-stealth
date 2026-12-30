// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Symbolic properties for sweep nullifier binding, depositor-scoped notes and note-bound
// gas-note nullifiers. Run with: halmos --contract AuthorizationProperties
// Forge does not run check_ functions. keccak256 is modelled by Halmos as an injective function,
// so the separation properties below hold under that collision-resistance assumption.
// Author: Sirius (@siriusthemaster)

import {Vm} from "forge-std/Vm.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract AuthorizationProperties {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        verifier.registerConsumer(address(this));
    }

    /// Notes that share owner and salt but differ in value have different nullifiers.
    function check_nullifierSeparatesValues(address owner, bytes32 salt, uint256 v1, uint256 v2, address depositor)
        public
        view
    {
        vm.assume(v1 != v2);
        bytes32 secret = frames.noteSecret(owner, salt);
        bytes32 n1 = frames.noteNullifier(secret, frames.noteId(depositor, frames.noteCommitment(secret, v1)));
        bytes32 n2 = frames.noteNullifier(secret, frames.noteId(depositor, frames.noteCommitment(secret, v2)));
        assert(n1 != n2);
    }

    /// The same commitment deposited by two accounts gives two note ids and two nullifiers.
    function check_depositorSeparatesNotes(address d1, address d2, bytes32 secret, uint256 value) public view {
        vm.assume(d1 != d2);
        bytes32 c = frames.noteCommitment(secret, value);
        bytes32 id1 = frames.noteId(d1, c);
        bytes32 id2 = frames.noteId(d2, c);
        assert(id1 != id2);
        assert(frames.noteNullifier(secret, id1) != frames.noteNullifier(secret, id2));
    }

    /// A sweep nullifier is bound to exactly one (stealthAccount, stealthId) pair.
    function check_sweepNullifierBinding(address a1, bytes32 id1, address a2, bytes32 id2) public view {
        vm.assume(a1 != a2 || id1 != id2);
        assert(verifier.sweepNullifierFor(a1, id1) != verifier.sweepNullifierFor(a2, id2));
    }

    /// A deposit by any other account under a commitment never blocks or alters the deposit of
    /// the honest account under that commitment.
    function check_foreignDepositDoesNotBlock(address squatter, address honest, bytes32 c, uint96 v1, uint96 v2)
        public
    {
        vm.assume(squatter != honest && c != bytes32(0) && v1 != 0 && v2 != 0);
        vm.assume(squatter != address(frames) && honest != address(frames));
        vm.deal(squatter, v1);
        vm.prank(squatter);
        frames.depositGasNote{value: v1}(c);
        vm.deal(honest, v2);
        vm.prank(honest);
        bytes32 id = frames.depositGasNote{value: v2}(c);
        assert(id == frames.noteId(honest, c));
        (uint256 deposited, uint256 remaining, bool spent) = frames.notes(id);
        assert(deposited == v2 && remaining == v2 && !spent);
        (deposited,,) = frames.notes(frames.noteId(squatter, c));
        assert(deposited == v1);
    }

    /// The verifier never records a sweep nullifier that is not bound to its stealth account.
    function check_consumeSweepsRequiresBoundNullifier(
        address acct,
        address dest,
        uint256 amount,
        bytes32 id,
        bytes32 sn,
        bytes32 c
    ) public {
        LeanPcsStealthVerifier.SweepStatement[] memory st = new LeanPcsStealthVerifier.SweepStatement[](1);
        st[0] = LeanPcsStealthVerifier.SweepStatement({
            stealthAccount: acct,
            destination: dest,
            amount: amount,
            stealthId: id,
            sweepNullifier: sn,
            gasNoteCommitment: c
        });
        bytes32[] memory cs = new bytes32[](1);
        cs[0] = c;
        bytes memory ref = verifier.encodeProofRef(verifier.deriveProofRef(st, cs));
        bool wasUsed = verifier.sweepNullifierUsed(sn);
        try verifier.consumeSweeps(ref, st, cs) {
            assert(sn == verifier.sweepNullifierFor(acct, id));
            assert(!wasUsed);
            assert(verifier.sweepNullifierUsed(sn));
        } catch {
            assert(verifier.sweepNullifierUsed(sn) == wasUsed);
        }
    }

    /// approveSelfFunded rejects every transaction whose nonce differs from the payer nonce, and
    /// the payer is the first note owner, not the named sender.
    function check_nonceKeyedByPayer(address owner, address sender, uint256 nonce) public view {
        vm.assume(nonce != 0);
        SelfFundedStealthFrame.FrameTx memory t;
        t.chainId = block.chainid;
        t.nonce = nonce;
        t.sender = sender;
        t.frames = new SelfFundedStealthFrame.Frame[](2);
        t.frames[0] = SelfFundedStealthFrame.Frame({mode: 1, flags: 3, target: address(frames), gasLimit: 0, value: 0, data: ""});
        t.frames[1] = SelfFundedStealthFrame.Frame({mode: 2, flags: 0, target: address(0xBEEF), gasLimit: 0, value: 0, data: ""});
        t.statements = new LeanPcsStealthVerifier.SweepStatement[](1);
        t.gasNoteCommitments = new bytes32[](1);
        t.gasNoteNullifiers = new bytes32[](1);
        t.noteAuths = new SelfFundedStealthFrame.NoteAuth[](1);
        t.noteAuths[0].owner = owner;
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](1);
        // Fresh state: every payer nonce is 0, so a non-zero nonce must be rejected as a replay
        // before any other check, whatever sender is named.
        try frames.approveSelfFunded(t) {
            assert(false);
        } catch (bytes memory err) {
            assert(keccak256(err) == keccak256(abi.encodeWithSelector(SelfFundedStealthFrame.Replay.selector, 0, nonce)));
        }
    }
}
