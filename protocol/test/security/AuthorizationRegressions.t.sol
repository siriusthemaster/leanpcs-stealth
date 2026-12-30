// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Regression tests for sweep authorization, payer nonces, depositor-scoped notes and note-bound
// gas-note nullifiers. Each regression scenario asserts the safe behaviour; the positive tests
// check the legitimate flows that the same rules must keep working.
// Author: Sirius (@siriusthemaster)
// Disposable test keys only.

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract AuthSink {
    uint256 public pings;

    function ping() external {
        pings += 1;
    }
}

contract AuthorizationRegressionsTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    AuthSink internal sink;

    uint256 internal constant VICTIM_KEY = 0xB0B1;
    uint256 internal constant OTHER_KEY = 0xE7E1;
    uint256 internal constant STEALTH_KEY = 0x57EA77;
    uint256 internal constant OTHER_STEALTH_KEY = 0x57EA88;
    address internal constant VICTIM_SENDER = address(0x5E4D77);

    struct Note {
        uint256 key;
        bytes32 salt;
        uint256 value;
        address depositor;
    }

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        sink = new AuthSink();
        vm.coinbase(address(0xC0FFEE));
    }

    // ------------------------------------------------------------------ helpers

    function _commit(Note memory n) internal view returns (bytes32) {
        return frames.noteCommitment(frames.noteSecret(vm.addr(n.key), n.salt), n.value);
    }

    function _deposit(Note memory n) internal returns (bytes32 c) {
        c = _commit(n);
        vm.deal(n.depositor, n.value);
        vm.prank(n.depositor);
        frames.depositGasNote{value: n.value}(c);
    }

    function _note(uint256 key, bytes32 salt, uint256 value) internal pure returns (Note memory) {
        return Note({key: key, salt: salt, value: value, depositor: vm.addr(key)});
    }

    function _statement(uint256 stealthKey, bytes32 label, bytes32 c)
        internal
        view
        returns (LeanPcsStealthVerifier.SweepStatement memory st)
    {
        address acct = vm.addr(stealthKey);
        bytes32 id = keccak256(abi.encode("auth-id", label));
        st = LeanPcsStealthVerifier.SweepStatement({
            stealthAccount: acct,
            destination: address(0xDE5777),
            amount: 1 ether,
            stealthId: id,
            sweepNullifier: verifier.sweepNullifierFor(acct, id),
            gasNoteCommitment: c
        });
    }

    /// @dev Unsigned transaction for one note and one statement. `nonce` is the payer nonce.
    function _tx(Note memory n, LeanPcsStealthVerifier.SweepStatement memory st, address sender)
        internal
        view
        returns (SelfFundedStealthFrame.FrameTx memory t)
    {
        bytes32 c = _commit(n);
        st.gasNoteCommitment = c;
        t.chainId = block.chainid;
        t.nonce = frames.nonceOf(vm.addr(n.key));
        t.sender = sender;
        t.maxFeePerGas = 1 gwei;
        t.statements = new LeanPcsStealthVerifier.SweepStatement[](1);
        t.statements[0] = st;
        t.gasNoteCommitments = new bytes32[](1);
        t.gasNoteCommitments[0] = c;
        t.gasNoteNullifiers = new bytes32[](1);
        t.gasNoteNullifiers[0] =
            frames.noteNullifier(frames.noteSecret(vm.addr(n.key), n.salt), frames.noteId(n.depositor, c));
        t.proofRef = verifier.encodeProofRef(verifier.deriveProofRef(t.statements, t.gasNoteCommitments));
        t.frames = new SelfFundedStealthFrame.Frame[](2);
        t.frames[0] =
            SelfFundedStealthFrame.Frame({mode: 1, flags: 3, target: address(frames), gasLimit: 100_000, value: 0, data: ""});
        t.frames[1] = SelfFundedStealthFrame.Frame({
            mode: 2, flags: 0, target: address(sink), gasLimit: 100_000, value: 0, data: abi.encodeCall(AuthSink.ping, ())
        });
    }

    function _signNote(SelfFundedStealthFrame.FrameTx memory t, Note memory n) internal view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(n.key, frames.frameTxDigest(t));
        t.noteAuths = new SelfFundedStealthFrame.NoteAuth[](1);
        t.noteAuths[0] = SelfFundedStealthFrame.NoteAuth({
            owner: vm.addr(n.key), salt: n.salt, value: n.value, depositor: n.depositor, v: v, r: r, s: s
        });
    }

    function _signStealth(SelfFundedStealthFrame.FrameTx memory t, uint256 stealthKey) internal view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(stealthKey, frames.stealthAuthDigest(t));
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](1);
        t.stealthAuths[0] = SelfFundedStealthFrame.StealthAuth({v: v, r: r, s: s});
    }

    function _signed(Note memory n, uint256 stealthKey, bytes32 label, address sender)
        internal
        view
        returns (SelfFundedStealthFrame.FrameTx memory t)
    {
        t = _tx(n, _statement(stealthKey, label, bytes32(0)), sender);
        _signNote(t, n);
        _signStealth(t, stealthKey);
    }

    function _spent(Note memory n) internal view returns (bool spent) {
        (,, spent) = frames.notes(frames.noteId(n.depositor, _commit(n)));
    }

    // ------------------------------------------------------------------ sweep authorization

    /// A copied statement placed under another party's gas note cannot consume the sweep nullifier,
    /// with or without the victim's stealth signature; the victim's transaction still lands.
    function test_copiedStatementCannotConsumeSweepNullifier() public {
        Note memory victim = _note(VICTIM_KEY, "victim", 1 ether);
        Note memory other = _note(OTHER_KEY, "other", 1 ether);
        _deposit(victim);
        _deposit(other);
        SelfFundedStealthFrame.FrameTx memory victimTx = _signed(victim, STEALTH_KEY, "sweep", VICTIM_SENDER);
        bytes32 sn = victimTx.statements[0].sweepNullifier;

        // Copy without any stealth authorization of the new transaction.
        LeanPcsStealthVerifier.SweepStatement memory copied = _statement(STEALTH_KEY, "sweep", bytes32(0));
        assertEq(copied.sweepNullifier, sn);
        SelfFundedStealthFrame.FrameTx memory copyTx = _tx(other, copied, vm.addr(OTHER_KEY));
        _signNote(copyTx, other);
        copyTx.stealthAuths = victimTx.stealthAuths; // replayed signature over the victim's digest
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.BadStealthAuth.selector, 0));
        frames.execute(copyTx, 50_000);

        // Copy signed by the copier's own key instead of the stealth key.
        _signStealth(copyTx, OTHER_KEY);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.BadStealthAuth.selector, 0));
        frames.execute(copyTx, 50_000);

        assertFalse(verifier.sweepNullifierUsed(sn), "copied statement left the nullifier fresh");
        assertFalse(_spent(other), "failed copy spent nothing");
        frames.execute(victimTx, 50_000);
        assertTrue(verifier.sweepNullifierUsed(sn));
        assertEq(sink.pings(), 1);
    }

    /// A statement for the copier's own stealth account cannot reuse the victim's sweep nullifier.
    function test_ownStealthAccountCannotSquatForeignSweepNullifier() public {
        Note memory victim = _note(VICTIM_KEY, "victim", 1 ether);
        Note memory other = _note(OTHER_KEY, "other", 1 ether);
        _deposit(victim);
        _deposit(other);
        SelfFundedStealthFrame.FrameTx memory victimTx = _signed(victim, STEALTH_KEY, "sweep", VICTIM_SENDER);
        bytes32 sn = victimTx.statements[0].sweepNullifier;

        LeanPcsStealthVerifier.SweepStatement memory squat = _statement(OTHER_STEALTH_KEY, "sweep", bytes32(0));
        squat.sweepNullifier = sn;
        SelfFundedStealthFrame.FrameTx memory squatTx = _tx(other, squat, vm.addr(OTHER_KEY));
        _signNote(squatTx, other);
        _signStealth(squatTx, OTHER_STEALTH_KEY);
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.UnboundSweepNullifier.selector, 0));
        frames.execute(squatTx, 50_000);

        frames.execute(victimTx, 50_000);
        assertTrue(verifier.sweepNullifierUsed(sn));
    }

    /// The verifier refuses to record a sweep nullifier that is not bound to its stealth account,
    /// whichever registered consumer asks.
    function test_verifierRejectsUnboundSweepNullifier() public {
        LeanPcsStealthVerifier.SweepStatement[] memory st = new LeanPcsStealthVerifier.SweepStatement[](1);
        st[0] = _statement(STEALTH_KEY, "direct", keccak256("c"));
        st[0].sweepNullifier = keccak256("foreign");
        bytes32[] memory c = new bytes32[](1);
        c[0] = keccak256("c");
        bytes memory ref = verifier.encodeProofRef(verifier.deriveProofRef(st, c));
        verifier.registerConsumer(address(this));
        vm.expectRevert(abi.encodeWithSelector(LeanPcsStealthVerifier.UnboundSweepNullifier.selector, 0));
        verifier.consumeSweeps(ref, st, c);
        assertFalse(verifier.sweepNullifierUsed(keccak256("foreign")));
    }

    /// The stealth signature is role separated: a note owner signature over frameTxDigest by the
    /// same key does not count as a stealth authorization.
    function test_noteDigestSignatureIsNotStealthAuth() public {
        Note memory n = _note(STEALTH_KEY, "same-key", 1 ether);
        _deposit(n);
        SelfFundedStealthFrame.FrameTx memory t = _tx(n, _statement(STEALTH_KEY, "same-key", bytes32(0)), VICTIM_SENDER);
        _signNote(t, n);
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](1);
        t.stealthAuths[0] = SelfFundedStealthFrame.StealthAuth({v: t.noteAuths[0].v, r: t.noteAuths[0].r, s: t.noteAuths[0].s});
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.BadStealthAuth.selector, 0));
        frames.execute(t, 50_000);
        _signStealth(t, STEALTH_KEY);
        frames.execute(t, 50_000);
        assertEq(sink.pings(), 1);
    }

    /// Missing stealth authorizations are a length mismatch.
    function test_missingStealthAuthRejected() public {
        Note memory n = _note(VICTIM_KEY, "victim", 1 ether);
        _deposit(n);
        SelfFundedStealthFrame.FrameTx memory t = _signed(n, STEALTH_KEY, "missing", VICTIM_SENDER);
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](0);
        vm.expectRevert(SelfFundedStealthFrame.LengthMismatch.selector);
        frames.execute(t, 50_000);
    }

    // ------------------------------------------------------------------ payer nonce

    /// A third party naming the same sender cannot void the sender's pending signed transaction.
    function test_thirdPartyCannotVoidPendingTransaction() public {
        Note memory victim = _note(VICTIM_KEY, "victim", 1 ether);
        Note memory other = _note(OTHER_KEY, "other", 1 ether);
        _deposit(victim);
        _deposit(other);
        SelfFundedStealthFrame.FrameTx memory victimTx = _signed(victim, STEALTH_KEY, "victim", VICTIM_SENDER);
        SelfFundedStealthFrame.FrameTx memory otherTx = _signed(other, OTHER_STEALTH_KEY, "other", VICTIM_SENDER);
        frames.execute(otherTx, 50_000);
        assertEq(frames.nonceOf(VICTIM_SENDER), 0, "sender has no nonce role");
        assertEq(frames.nonceOf(vm.addr(OTHER_KEY)), 1, "only the third party's own payer nonce moved");
        frames.execute(victimTx, 50_000);
        assertEq(sink.pings(), 2);
        assertEq(frames.nonceOf(vm.addr(VICTIM_KEY)), 1);
    }

    /// The payer nonce still orders and replay-protects the payer's own transactions.
    function test_payerNonceOrdersOwnTransactions() public {
        Note memory a = _note(VICTIM_KEY, "a", 1 ether);
        Note memory b = _note(VICTIM_KEY, "b", 1 ether);
        _deposit(a);
        _deposit(b);
        SelfFundedStealthFrame.FrameTx memory t1 = _signed(a, STEALTH_KEY, "a", VICTIM_SENDER);
        SelfFundedStealthFrame.FrameTx memory t2 = _signed(b, STEALTH_KEY, "b", VICTIM_SENDER); // also nonce 0
        frames.execute(t1, 50_000);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.Replay.selector, 1, 0));
        frames.execute(t2, 50_000);
        t2.nonce = 1;
        _signNote(t2, b);
        _signStealth(t2, STEALTH_KEY);
        frames.execute(t2, 50_000);
        assertEq(frames.nonceOf(vm.addr(VICTIM_KEY)), 2);
    }

    // ------------------------------------------------------------------ depositor-scoped notes

    /// A front-run deposit under a pending commitment does not block the honest deposit, and the
    /// squatter's deposit cannot be used to spend the honest note.
    function test_frontRunDepositDoesNotBlockHonestDeposit() public {
        Note memory honest = Note({key: VICTIM_KEY, salt: "victim", value: 1 ether, depositor: address(0xD3F0)});
        bytes32 c = _commit(honest);
        address squatter = address(0xBAD);
        vm.deal(squatter, 1);
        vm.prank(squatter);
        frames.depositGasNote{value: 1}(c);
        _deposit(honest);

        // Naming the squatter's record fails the value check; the honest record spends normally.
        Note memory viaSquat = Note({key: VICTIM_KEY, salt: "victim", value: 1 ether, depositor: squatter});
        SelfFundedStealthFrame.FrameTx memory bad = _signed(viaSquat, STEALTH_KEY, "deposit", VICTIM_SENDER);
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.NoteValueMismatch.selector, 0));
        frames.execute(bad, 50_000);

        frames.execute(_signed(honest, STEALTH_KEY, "deposit", VICTIM_SENDER), 50_000);
        assertEq(sink.pings(), 1);
        assertTrue(_spent(honest));
        assertTrue(frames.conserved());
    }

    /// One depositor still cannot deposit twice under one commitment.
    function test_sameDepositorCannotDepositTwice() public {
        Note memory n = _note(VICTIM_KEY, "twice", 1 ether);
        bytes32 c = _deposit(n);
        vm.deal(n.depositor, 1 ether);
        vm.prank(n.depositor);
        vm.expectRevert(SelfFundedStealthFrame.CommitmentExists.selector);
        frames.depositGasNote{value: 1 ether}(c);
    }

    /// Changing the depositor in the opening changes the nullifier the owner signed.
    function test_depositorIsBoundThroughNullifier() public {
        Note memory n = _note(VICTIM_KEY, "bound", 1 ether);
        Note memory twin = Note({key: VICTIM_KEY, salt: "bound", value: 1 ether, depositor: address(0xD3F1)});
        _deposit(n);
        _deposit(twin);
        SelfFundedStealthFrame.FrameTx memory t = _signed(n, STEALTH_KEY, "bound", VICTIM_SENDER);
        t.noteAuths[0].depositor = twin.depositor;
        vm.expectRevert(abi.encodeWithSelector(SelfFundedStealthFrame.BadNullifier.selector, 0));
        frames.execute(t, 50_000);
    }

    // ------------------------------------------------------------------ note-bound nullifiers

    /// Two notes with the same owner and salt but different values are spent independently.
    function test_sameOwnerSaltDifferentValuesBothSpendable() public {
        Note memory a = _note(VICTIM_KEY, "shared", 1 ether);
        Note memory b = _note(VICTIM_KEY, "shared", 2 ether);
        _deposit(a);
        _deposit(b);
        SelfFundedStealthFrame.FrameTx memory ta = _signed(a, STEALTH_KEY, "a", VICTIM_SENDER);
        frames.execute(ta, 50_000);
        SelfFundedStealthFrame.FrameTx memory tb = _signed(b, STEALTH_KEY, "b", VICTIM_SENDER);
        assertTrue(ta.gasNoteNullifiers[0] != tb.gasNoteNullifiers[0], "distinct nullifiers");
        frames.execute(tb, 50_000);
        assertEq(sink.pings(), 2);
        assertTrue(_spent(a) && _spent(b));
        assertTrue(frames.conserved());
    }

    /// Spending a note twice is still rejected.
    function test_noteCannotBeSpentTwice() public {
        Note memory n = _note(VICTIM_KEY, "once", 1 ether);
        _deposit(n);
        frames.execute(_signed(n, STEALTH_KEY, "once-a", VICTIM_SENDER), 50_000);
        SelfFundedStealthFrame.FrameTx memory again = _signed(n, STEALTH_KEY, "once-b", VICTIM_SENDER);
        vm.expectRevert(
            abi.encodeWithSelector(LeanPcsStealthVerifier.GasNoteNullifierSpent.selector, again.gasNoteNullifiers[0])
        );
        frames.execute(again, 50_000);
    }

    // ------------------------------------------------------------------ fuzz

    /// Nullifiers of notes that differ in value or depositor never collide.
    function testFuzz_noteNullifierSeparatesNotes(
        address owner,
        bytes32 salt,
        uint256 v1,
        uint256 v2,
        address d1,
        address d2
    ) public view {
        vm.assume(v1 != v2 || d1 != d2);
        bytes32 secret = frames.noteSecret(owner, salt);
        bytes32 n1 = frames.noteNullifier(secret, frames.noteId(d1, frames.noteCommitment(secret, v1)));
        bytes32 n2 = frames.noteNullifier(secret, frames.noteId(d2, frames.noteCommitment(secret, v2)));
        assertTrue(n1 != n2);
    }

    /// A sweep nullifier accepted for one stealth account is rejected for any other.
    function testFuzz_sweepNullifierBoundToAccount(uint256 keySeed, bytes32 id) public view {
        uint256 key = bound(keySeed, 1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140);
        vm.assume(key != STEALTH_KEY);
        bytes32 sn = verifier.sweepNullifierFor(vm.addr(STEALTH_KEY), id);
        assertTrue(verifier.sweepNullifierFor(vm.addr(key), id) != sn);
    }
}
