// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Security hardening regression tests for leanpcs-stealth.
// Each test asserts the SAFE behaviour and fails on the pre-fix source (commit 983aa11).
// Author: Sirius (@siriusthemaster)
//
// Helpers below exercise NoteAuth and pull-based refund withdrawals; everything
// else (including revert selectors, computed from their signatures) also compiles against the
// pre-fix source, so the same scenarios can be replayed there to show they fail.

import {Test} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract HardeningSink {
    uint256 public pings;

    function ping() external {
        pings += 1;
    }
}

contract HardeningNoReceive {}

contract HardeningRegressionTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    HardeningSink internal sink;

    // Disposable test keys only.
    uint256 internal constant VICTIM_KEY = 0xA11CE;
    uint256 internal constant ATTACKER_KEY = 0xBADBAD;
    uint256 internal constant STEALTH_KEY = 0x57EA1;
    address internal victim;
    address internal attacker;

    bytes4 internal constant BAD_NOTE_OPENING = bytes4(keccak256("BadNoteOpening(uint256)"));
    bytes4 internal constant BAD_NULLIFIER = bytes4(keccak256("BadNullifier(uint256)"));
    bytes4 internal constant BAD_NOTE_AUTH = bytes4(keccak256("BadNoteAuth(uint256)"));
    bytes4 internal constant NOTE_VALUE_MISMATCH = bytes4(keccak256("NoteValueMismatch(uint256)"));
    bytes4 internal constant FORBIDDEN_TARGET = bytes4(keccak256("ForbiddenTarget(uint256)"));
    bytes4 internal constant ZERO_RECIPIENT = bytes4(keccak256("ZeroRecipient()"));

    struct Opening {
        uint256 key;
        bytes32 salt;
        uint256 value;
    }

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        sink = new HardeningSink();
        victim = vm.addr(VICTIM_KEY);
        attacker = vm.addr(ATTACKER_KEY);
        vm.coinbase(address(0xC01));
    }

    // ------------------------------------------------------------------ helpers

    function _secret(address owner, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("leanpcs-stealth/gas-note-secret/v1"), owner, salt));
    }

    function _commitment(Opening memory o) internal view returns (bytes32) {
        return frames.noteCommitment(_secret(vm.addr(o.key), o.salt), o.value);
    }

    function _deposit(Opening memory o, uint256 amount) internal returns (bytes32 c) {
        c = _commitment(o);
        address depositor = vm.addr(o.key);
        vm.deal(depositor, amount);
        vm.prank(depositor);
        frames.depositGasNote{value: amount}(c);
    }

    function _build(bytes32 commitment, bytes32 gasNullifier, address sender, uint256 fee, address target, bytes memory data)
        internal
        view
        returns (SelfFundedStealthFrame.FrameTx memory t)
    {
        t.chainId = block.chainid;
        t.nonce = frames.nonceOf(sender);
        t.sender = sender;
        t.maxFeePerGas = fee;
        t.statements = _statement(commitment, gasNullifier);
        t.gasNoteCommitments = new bytes32[](1);
        t.gasNoteCommitments[0] = commitment;
        t.gasNoteNullifiers = new bytes32[](1);
        t.gasNoteNullifiers[0] = gasNullifier;
        t.proofRef = verifier.encodeProofRef(verifier.deriveProofRef(t.statements, t.gasNoteCommitments));
        t.frames = _frames(target, data);
    }

    function _statement(bytes32 commitment, bytes32 gasNullifier)
        internal
        view
        returns (LeanPcsStealthVerifier.SweepStatement[] memory st)
    {
        address stealth = vm.addr(STEALTH_KEY);
        bytes32 id = keccak256(abi.encode("id", commitment, gasNullifier));
        st = new LeanPcsStealthVerifier.SweepStatement[](1);
        st[0] = LeanPcsStealthVerifier.SweepStatement({
            stealthAccount: stealth,
            destination: address(0xDE57),
            amount: 1 ether,
            stealthId: id,
            sweepNullifier: verifier.sweepNullifierFor(stealth, id),
            gasNoteCommitment: commitment
        });
    }

    function _nullifier(Opening memory o, address depositor) internal view returns (bytes32) {
        return frames.noteNullifier(_secret(vm.addr(o.key), o.salt), frames.noteId(depositor, _commitment(o)));
    }

    function _frames(address target, bytes memory data) internal view returns (SelfFundedStealthFrame.Frame[] memory fr) {
        fr = new SelfFundedStealthFrame.Frame[](2);
        fr[0] = SelfFundedStealthFrame.Frame({mode: 1, flags: 3, target: address(frames), gasLimit: 100_000, value: 0, data: ""});
        fr[1] = SelfFundedStealthFrame.Frame({mode: 2, flags: 0, target: target, gasLimit: 100_000, value: 0, data: data});
    }

    function _honest(Opening memory o, address sender, uint256 fee) internal view returns (SelfFundedStealthFrame.FrameTx memory t) {
        t = _build(
            _commitment(o),
            _nullifier(o, vm.addr(o.key)),
            sender,
            fee,
            address(sink),
            abi.encodeCall(HardeningSink.ping, ())
        );
    }

    /// @dev Attach the note opening, the owner signature and the stealth key signature. The note
    ///      was deposited by its owner address.
    function _sign(SelfFundedStealthFrame.FrameTx memory t, Opening memory o) internal view {
        _signAs(t, o, vm.addr(o.key));
    }

    function _signAs(SelfFundedStealthFrame.FrameTx memory t, Opening memory o, address depositor) internal view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(o.key, frames.frameTxDigest(t));
        t.noteAuths = new SelfFundedStealthFrame.NoteAuth[](1);
        t.noteAuths[0] = SelfFundedStealthFrame.NoteAuth({
            owner: vm.addr(o.key), salt: o.salt, value: o.value, depositor: depositor, v: v, r: r, s: s
        });
        (v, r, s) = vm.sign(STEALTH_KEY, frames.stealthAuthDigest(t));
        t.stealthAuths = new SelfFundedStealthFrame.StealthAuth[](1);
        t.stealthAuths[0] = SelfFundedStealthFrame.StealthAuth({v: v, r: r, s: s});
    }

    /// @dev API-dependent: withdraw msg.sender's refund credit to `to` (withdrawRefund(address)).
    function _withdrawTo(address to) internal returns (uint256) {
        return frames.withdrawRefund(to);
    }

    /// @dev Spent flag of commitment `c` deposited by `depositor`.
    function _spent(bytes32 c, address depositor) internal view returns (bool spent) {
        (,, spent) = frames.notes(frames.noteId(depositor, c));
    }

    // ------------------------------------------------------------------ Note ownership auth

    /// Attacker knows only the public commitment and signs with its own key and its own opening.
    function test_security_01_forgedAuthCannotSpendVictimNote() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 5 ether});
        bytes32 c = _deposit(v, 5 ether);
        SelfFundedStealthFrame.FrameTx memory t =
            _build(c, keccak256("random"), attacker, 0, address(sink), abi.encodeCall(HardeningSink.ping, ()));
        _signAs(t, Opening({key: ATTACKER_KEY, salt: keccak256("attacker salt"), value: 5 ether}), victim);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(BAD_NOTE_OPENING, 0));
        frames.execute(t, 0);
        assertFalse(_spent(c, victim), "victim note untouched");
        assertEq(frames.refundCredit(attacker), 0, "no credit to attacker");
    }

    /// Even the rightful owner cannot pair a note with a nullifier not derived from its secret.
    function test_security_01_nullifierMustDeriveFromNoteSecret() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 2 ether});
        bytes32 c = _deposit(v, 2 ether);
        SelfFundedStealthFrame.FrameTx memory t =
            _build(c, keccak256("unrelated nullifier"), victim, 1 gwei, address(sink), abi.encodeCall(HardeningSink.ping, ()));
        _sign(t, v);
        vm.expectRevert(abi.encodeWithSelector(BAD_NULLIFIER, 0));
        frames.execute(t, 0);
        assertFalse(_spent(c, victim));
    }

    /// The executor cannot raise the fee or the gas budget the note owner signed.
    function test_security_01_executorCannotRaiseSignedFee() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 2 ether});
        bytes32 c = _deposit(v, 2 ether);
        SelfFundedStealthFrame.FrameTx memory t = _honest(v, victim, 1 gwei);
        _sign(t, v);
        t.maxFeePerGas = 1000 gwei;
        vm.expectRevert(abi.encodeWithSelector(BAD_NOTE_AUTH, 0));
        frames.execute(t, type(uint256).max);
        t.maxFeePerGas = 1 gwei;
        t.frames[1].gasLimit = 1_000_000_000;
        vm.expectRevert(abi.encodeWithSelector(BAD_NOTE_AUTH, 0));
        frames.execute(t, type(uint256).max);
        assertFalse(_spent(c, victim));
    }

    // ------------------------------------------------------------------ Sender frame target guard

    /// A SENDER frame into the verifier is rejected, victim nullifiers stay fresh.
    function test_security_02_senderFrameToVerifierRejected() public {
        Opening memory a = Opening({key: ATTACKER_KEY, salt: keccak256("attacker salt"), value: 1 ether});
        bytes32 c = _deposit(a, 1 ether);
        bytes32[] memory g = new bytes32[](1);
        g[0] = keccak256("victim gas nullifier");
        SelfFundedStealthFrame.FrameTx memory t = _build(
            c,
            _nullifier(a, attacker),
            attacker,
            0,
            address(verifier),
            abi.encodeCall(LeanPcsStealthVerifier.consumeGasNotes, (g))
        );
        _sign(t, a);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(FORBIDDEN_TARGET, 1));
        frames.execute(t, 0);
        assertFalse(verifier.gasNoteNullifierUsed(g[0]), "victim gas nullifier fresh");
    }

    /// A SENDER frame into the frame contract itself is rejected as well.
    function test_security_02_senderFrameToSelfRejected() public {
        Opening memory a = Opening({key: ATTACKER_KEY, salt: keccak256("attacker salt"), value: 1 ether});
        bytes32 c = _deposit(a, 1 ether);
        SelfFundedStealthFrame.FrameTx memory t = _build(
            c,
            _nullifier(a, attacker),
            attacker,
            0,
            address(frames),
            abi.encodeWithSignature("withdrawRefund()")
        );
        _sign(t, a);
        vm.expectRevert(abi.encodeWithSelector(FORBIDDEN_TARGET, 1));
        frames.approveSelfFunded(t);
    }

    // ------------------------------------------------------------------ Refund withdrawal isolation

    /// A mempool copier that swaps `sender` (refund recipient) is rejected; the honest tx still lands.
    function test_security_03_copiedTxWithSwappedSenderReverts() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 2 ether});
        bytes32 c = _deposit(v, 2 ether);
        SelfFundedStealthFrame.FrameTx memory honest = _honest(v, victim, 1 gwei);
        _sign(honest, v);

        SelfFundedStealthFrame.FrameTx memory copied = _honest(v, victim, 1 gwei);
        _sign(copied, v);
        copied.sender = attacker;
        copied.nonce = frames.nonceOf(attacker);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(BAD_NOTE_AUTH, 0));
        frames.execute(copied, 0);
        assertEq(frames.refundCredit(attacker), 0, "copier gets nothing");
        assertFalse(_spent(c, victim));

        frames.execute(honest, 0);
        assertGt(frames.refundCredit(victim), 1.99 ether, "refund reaches the signed sender");
        assertTrue(frames.conserved());
    }

    // ------------------------------------------------------------------ Batch & nullifier bounds

    /// A sender without a payable receive can route its refund to another address.
    function test_security_04_withdrawRefundToRecipient() public {
        HardeningNoReceive nr = new HardeningNoReceive();
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("nr salt"), value: 1 ether});
        _deposit(v, 1 ether);
        SelfFundedStealthFrame.FrameTx memory t = _honest(v, address(nr), 0);
        _sign(t, v);
        frames.execute(t, 0);
        uint256 credit = frames.refundCredit(address(nr));
        assertEq(credit, 1 ether);
        address payable to = payable(address(0xBEEF));
        vm.prank(address(nr));
        _withdrawTo(to);
        assertEq(to.balance, credit, "refund delivered to chosen recipient");
        assertEq(frames.refundCredit(address(nr)), 0);
        assertTrue(frames.conserved());
    }

    function test_security_04_withdrawRefundRejectsZeroRecipient() public {
        vm.expectRevert(ZERO_RECIPIENT);
        _withdrawTo(address(0));
    }

    // ------------------------------------------------------------------ Informational

    /// Info 1: the owner signature covers every frame, so a relayer cannot swap the SENDER call.
    function test_security_INFO1_relayerCannotSwapSenderFrame() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 1 ether});
        _deposit(v, 1 ether);
        SelfFundedStealthFrame.FrameTx memory t = _honest(v, victim, 0);
        _sign(t, v);
        HardeningSink other = new HardeningSink();
        t.frames[1].target = address(other);
        vm.expectRevert(abi.encodeWithSelector(BAD_NOTE_AUTH, 0));
        frames.execute(t, 0);
        assertEq(other.pings(), 0);
    }

    /// Info 2: the reported payer is the key that authorized the note, not commitment bits.
    function test_security_INFO2_payerIsNoteOwner() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 1 ether});
        _deposit(v, 1 ether);
        SelfFundedStealthFrame.FrameTx memory t = _honest(v, victim, 0);
        _sign(t, v);
        assertEq(frames.approveSelfFunded(t).payer, victim);
    }

    /// Info 3: the opened value must equal the deposited amount.
    function test_security_INFO3_depositMustMatchCommittedValue() public {
        Opening memory v = Opening({key: VICTIM_KEY, salt: keccak256("victim salt"), value: 2 ether});
        bytes32 c = _deposit(v, 1 ether); // commitment says 2 ether, deposit is 1 ether
        SelfFundedStealthFrame.FrameTx memory t = _honest(v, victim, 0);
        _sign(t, v);
        vm.expectRevert(abi.encodeWithSelector(NOTE_VALUE_MISMATCH, 0));
        frames.execute(t, 0);
        assertFalse(_spent(c, victim));
    }
}
