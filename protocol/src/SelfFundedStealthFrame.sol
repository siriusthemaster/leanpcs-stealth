// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LeanPcsStealthVerifier} from "./LeanPcsStealthVerifier.sol";

/// @title SelfFundedStealthFrame
/// @notice EIP-8141 frame-compatible, self-funded gas-note verifier for stealth sweeps.
/// @dev A stealth recipient pre-deposits ETH into an unlinked Privacy Pool gas note
///      (commitment = keccak256(domain, secret, value)). Later a frame transaction pays its own gas
///      from that note:
///
///        Frame 0  VERIFY   target = SelfFundedStealthFrame   approveSelfFunded(...)  -> APPROVE(BOTH)
///        Frame 1  SENDER   target = <explicit sweep target>  sweep call
///        Frame 2  DEFAULT  target = SelfFundedStealthFrame   settleGasNote(...)     (optional)
///
///      Every frame names an explicit non-zero target (ACDT #109). No external paymaster or sponsor
///      frame exists, so the transaction is admissible to the public mempool after EIPs#12991 removed
///      paymasters and sponsored transactions from it.
///
///      Frame 0 is modeled as STATICCALL: approveSelfFunded is a view function and writes nothing.
///      Nullifiers are consumed in the settlement frame, which runs after validation.
///
///      Note ownership. A note secret is derived from a one-time owner key and a salt:
///        secret    = keccak256(NOTE_SECRET_DOMAIN, owner, salt)
///      A deposit is recorded under a note id scoped to its depositor, so a deposit by one account can
///      never occupy the slot of another account's deposit under the same commitment:
///        noteId    = keccak256(NOTE_ID_DOMAIN, depositor, commitment)
///        nullifier = keccak256(NOTE_NULLIFIER_DOMAIN, secret, noteId)
///      The nullifier covers the commitment (and therefore the value), so two notes that share an
///      owner and salt are spent independently.
///      To spend a note the transaction opens it (owner, salt, value, depositor) and carries an ECDSA
///      signature by `owner` over frameTxDigest(tx), which binds the chain, this contract, the nonce,
///      the sender (the refund recipient), maxFeePerGas, the proof reference, the statements, the
///      commitments, the nullifiers and every frame. The contract checks that the opening reproduces
///      the commitment and the nullifier and that the opened value equals the deposit. This is a
///      reference-level stand-in for a zero-knowledge spend proof; it reveals the opening on chain.
///
///      Sweep authorization. Every statement carries an ECDSA signature by its stealth account key
///      over stealthAuthDigest(tx) (a role-separated hash of frameTxDigest), and the verifier binds
///      every sweep nullifier to its stealth account. Only the stealth key holder can therefore cause
///      a sweep nullifier to be consumed, and only in the exact transaction it signed.
///
///      Nonce. The replay nonce is keyed by the payer (the owner key of the first gas note), which
///      signs the transaction, so a third party cannot advance it.
///      This contract is a local model of frame execution on a pre-Hegota EVM. It is not a client.
contract SelfFundedStealthFrame {
    uint8 public constant MODE_DEFAULT = 0;
    uint8 public constant MODE_VERIFY = 1;
    uint8 public constant MODE_SENDER = 2;

    uint8 public constant APPROVE_NONE = 0;
    uint8 public constant APPROVE_PAYMENT = 1;
    uint8 public constant APPROVE_EXECUTION = 2;
    uint8 public constant APPROVE_BOTH = 3;

    uint256 public constant FRAME_TX_INTRINSIC_COST = 9_000;
    uint256 public constant FRAME_TX_PER_FRAME_COST = 475;
    uint256 public constant MAX_FRAMES = 16;

    bytes32 public constant NOTE_COMMIT_DOMAIN = keccak256("leanpcs-stealth/gas-note-commitment/v1");
    bytes32 public constant NOTE_NULLIFIER_DOMAIN = keccak256("leanpcs-stealth/gas-note-nullifier/v2");
    bytes32 public constant NOTE_ID_DOMAIN = keccak256("leanpcs-stealth/gas-note-id/v1");
    bytes32 public constant NOTE_SECRET_DOMAIN = keccak256("leanpcs-stealth/gas-note-secret/v1");
    bytes32 public constant FRAME_TX_AUTH_DOMAIN = keccak256("leanpcs-stealth/frame-tx-authorization/v1");
    bytes32 public constant STEALTH_AUTH_DOMAIN = keccak256("leanpcs-stealth/stealth-sweep-authorization/v1");

    /// @dev secp256k1n / 2, upper bound for a non-malleable ECDSA `s`.
    uint256 private constant SECP256K1N_HALF = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    struct Frame {
        uint8 mode;
        uint8 flags;
        address target;
        uint256 gasLimit;
        uint256 value;
        bytes data;
    }

    /// @notice Opening of one gas note plus the owner's signature over frameTxDigest(tx).
    /// @param depositor the account that deposited the note (scopes the note id).
    struct NoteAuth {
        address owner;
        bytes32 salt;
        uint256 value;
        address depositor;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    /// @notice Signature by a statement's stealth account key over stealthAuthDigest(tx).
    struct StealthAuth {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    struct FrameTx {
        uint256 chainId;
        uint256 nonce;
        /// @dev Refund recipient. Bound into every signature. The nonce is keyed by the payer.
        address sender;
        uint256 maxFeePerGas;
        bytes proofRef;
        LeanPcsStealthVerifier.SweepStatement[] statements;
        bytes32[] gasNoteCommitments;
        bytes32[] gasNoteNullifiers;
        Frame[] frames;
        /// @dev One entry per gas note, same order as gasNoteCommitments. Not covered by the digest.
        NoteAuth[] noteAuths;
        /// @dev One entry per statement, same order as statements. Not covered by the digest.
        StealthAuth[] stealthAuths;
    }

    struct Note {
        uint256 deposited;
        uint256 remaining;
        bool spent;
    }

    struct Validation {
        uint8 scope;
        address payer;
        bytes32 commitmentRoot;
        uint256 maxCost;
        uint256 available;
    }

    struct ExecutionResult {
        uint8 approvedScope;
        address payer;
        bytes32 commitmentRoot;
        uint256 gasUsed;
        uint256 chargedCost;
        uint256 refundedToNotes;
        bool sweepReverted;
        uint256 sweepsSettled;
    }

    LeanPcsStealthVerifier public immutable VERIFIER;

    /// @notice Gas notes keyed by noteId(depositor, commitment).
    mapping(bytes32 => Note) public notes;
    /// @notice Replay nonce of each payer (owner key of the first gas note).
    mapping(address => uint256) public nonceOf;

    uint256 public totalDeposited;
    uint256 public totalRemaining;
    uint256 public totalCharged;
    uint256 public totalRefunded;
    uint256 public settledSweeps;
    /// @notice Pull-payment credits for unused gas-note balances, keyed by the frame transaction sender.
    mapping(address => uint256) public refundCredit;
    uint256 public totalRefundCredit;
    uint256 private _locked = 1;

    error EmptyTarget(uint256 index);
    error BadMode(uint256 index);
    error BadFrameCount();
    error BadLayout();
    error ScopeFlags(uint256 index);
    error ValueNotAllowed(uint256 index);
    error ChainMismatch();
    error Replay(uint256 expected, uint256 given);
    error ZeroDeposit();
    error ZeroCommitment();
    error CommitmentExists();
    error UnknownNote(bytes32 commitment);
    error NoteAlreadySpent(bytes32 commitment);
    error InsufficientGasNote(uint256 available, uint256 required);
    error ApprovalMissing();
    error LengthMismatch();
    error BadNullifier(uint256 index);
    error SweepCallFailed(uint256 index);
    error EthTransferFailed();
    error DuplicateNote(bytes32 commitment);
    error Reentrant();
    error NothingToWithdraw();
    error ForbiddenTarget(uint256 index);
    error BadNoteOpening(uint256 index);
    error NoteValueMismatch(uint256 index);
    error BadNoteAuth(uint256 index);
    error ZeroRecipient();
    error BadStealthAuth(uint256 index);

    event GasNoteDeposited(bytes32 indexed noteId, bytes32 indexed commitment, address indexed depositor, uint256 value);
    event GasNoteSettled(bytes32 indexed noteId, bytes32 indexed nullifier, uint256 charged, uint256 refunded);
    event RefundWithdrawn(address indexed account, address indexed to, uint256 amount);
    event FrameRan(uint256 indexed index, uint8 mode, address target, bool success);

    constructor(LeanPcsStealthVerifier verifier) {
        VERIFIER = verifier;
    }

    // ---------------------------------------------------------------------
    // Gas notes
    // ---------------------------------------------------------------------

    /// @notice Canonical commitment for a gas note. Computed off-chain by the depositor.
    function noteCommitment(bytes32 secret, uint256 value) public pure returns (bytes32) {
        return keccak256(abi.encode(NOTE_COMMIT_DOMAIN, secret, value));
    }

    /// @notice Storage key of a deposit: the commitment scoped to the depositing account.
    function noteId(address depositor, bytes32 commitment) public pure returns (bytes32) {
        return keccak256(abi.encode(NOTE_ID_DOMAIN, depositor, commitment));
    }

    /// @notice Nullifier of the note `id` (see noteId). Covers the commitment and so the value.
    function noteNullifier(bytes32 secret, bytes32 id) public pure returns (bytes32) {
        return keccak256(abi.encode(NOTE_NULLIFIER_DOMAIN, secret, id));
    }

    /// @notice Note secret derived from the one-time owner key address and a private salt.
    function noteSecret(address owner, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(NOTE_SECRET_DOMAIN, owner, salt));
    }

    /// @notice Digest every note owner signs. Covers every FrameTx field except noteAuths and
    ///         stealthAuths.
    function frameTxDigest(FrameTx calldata tx_) public view returns (bytes32) {
        bytes32 domainSeparator =
            keccak256(abi.encode(FRAME_TX_AUTH_DOMAIN, block.chainid, address(this), address(VERIFIER)));
        bytes32 body = keccak256(
            abi.encode(
                tx_.chainId,
                tx_.nonce,
                tx_.sender,
                tx_.maxFeePerGas,
                keccak256(tx_.proofRef),
                keccak256(abi.encode(tx_.statements)),
                keccak256(abi.encodePacked(tx_.gasNoteCommitments)),
                keccak256(abi.encodePacked(tx_.gasNoteNullifiers)),
                keccak256(abi.encode(tx_.frames))
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, body));
    }

    /// @notice Digest every stealth account key signs. Role separated from the note owner digest.
    function stealthAuthDigest(FrameTx calldata tx_) public view returns (bytes32) {
        return keccak256(abi.encode(STEALTH_AUTH_DOMAIN, frameTxDigest(tx_)));
    }

    function _recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s) private pure returns (address) {
        if (uint256(s) > SECP256K1N_HALF || (v != 27 && v != 28)) return address(0);
        return ecrecover(digest, v, r, s);
    }

    /// @notice Pre-deposit ETH into an unlinked gas note, recorded under noteId(msg.sender, commitment).
    function depositGasNote(bytes32 commitment) external payable returns (bytes32 id) {
        if (commitment == bytes32(0)) revert ZeroCommitment();
        if (msg.value == 0) revert ZeroDeposit();
        id = noteId(msg.sender, commitment);
        if (notes[id].deposited != 0) revert CommitmentExists();
        notes[id] = Note({deposited: msg.value, remaining: msg.value, spent: false});
        totalDeposited += msg.value;
        totalRemaining += msg.value;
        emit GasNoteDeposited(id, commitment, msg.sender, msg.value);
    }

    // ---------------------------------------------------------------------
    // Frame rules
    // ---------------------------------------------------------------------

    function intrinsicGas(uint256 frameCount) public pure returns (uint256) {
        return FRAME_TX_INTRINSIC_COST + frameCount * FRAME_TX_PER_FRAME_COST;
    }

    /// @notice Enforce explicit non-empty targets and the self-funded layout.
    function checkFrames(FrameTx calldata tx_) public view {
        uint256 n = tx_.frames.length;
        if (n < 2 || n > MAX_FRAMES) revert BadFrameCount();
        for (uint256 i = 0; i < n; i++) {
            Frame calldata f = tx_.frames[i];
            if (f.target == address(0)) revert EmptyTarget(i);
            if (f.mode != MODE_DEFAULT && f.mode != MODE_VERIFY && f.mode != MODE_SENDER) revert BadMode(i);
            if (f.value != 0) revert ValueNotAllowed(i);
        }
        // Layout: VERIFY (this contract) -> SENDER+ -> optional DEFAULT (this contract).
        if (tx_.frames[0].mode != MODE_VERIFY || tx_.frames[0].target != address(this)) revert BadLayout();
        if ((tx_.frames[0].flags & APPROVE_BOTH) != APPROVE_BOTH) revert ScopeFlags(0);
        bool seenSender = false;
        for (uint256 i = 1; i < n; i++) {
            Frame calldata f = tx_.frames[i];
            if (f.mode == MODE_VERIFY) revert BadLayout();
            if (f.mode == MODE_SENDER) {
                // The frame contract is the verifier's registered consumer: a SENDER call into the
                // verifier or into this contract would act with its authority (confused deputy).
                if (f.target == address(VERIFIER) || f.target == address(this)) revert ForbiddenTarget(i);
                if (seenSender && tx_.frames[i - 1].mode != MODE_SENDER) revert BadLayout();
                seenSender = true;
            } else {
                // DEFAULT settlement frame: only last, only this contract.
                if (i != n - 1 || f.target != address(this)) revert BadLayout();
            }
            if ((f.flags & APPROVE_BOTH) != 0) revert ScopeFlags(i);
        }
        if (!seenSender) revert BadLayout();
    }

    function maxCost(FrameTx calldata tx_) public pure returns (uint256) {
        uint256 gasBudget = intrinsicGas(tx_.frames.length);
        for (uint256 i = 0; i < tx_.frames.length; i++) {
            gasBudget += tx_.frames[i].gasLimit;
        }
        return gasBudget * tx_.maxFeePerGas;
    }

    // ---------------------------------------------------------------------
    // VERIFY frame (STATICCALL model, no writes)
    // ---------------------------------------------------------------------

    /// @notice APPROVE-style validation. View only, mirroring STATICCALL validation frames.
    function approveSelfFunded(FrameTx calldata tx_) public view returns (Validation memory v) {
        if (tx_.chainId != block.chainid) revert ChainMismatch();
        checkFrames(tx_);

        uint256 count = tx_.gasNoteCommitments.length;
        if (
            tx_.gasNoteNullifiers.length != count || tx_.noteAuths.length != count
                || tx_.stealthAuths.length != tx_.statements.length
        ) revert LengthMismatch();

        // Payer: the owner key that authorizes the first gas note, never an external paymaster. The
        // nonce is keyed by the payer, so only a transaction the payer signed can advance it. An
        // empty batch has no payer and is rejected by checkFresh below.
        if (count != 0) {
            v.payer = tx_.noteAuths[0].owner;
            if (nonceOf[v.payer] != tx_.nonce) revert Replay(nonceOf[v.payer], tx_.nonce);
        }

        v.commitmentRoot = VERIFIER.checkFresh(
            tx_.proofRef, tx_.statements, tx_.gasNoteCommitments, tx_.gasNoteNullifiers
        );

        bytes32 digest = frameTxDigest(tx_);
        for (uint256 i = 0; i < count; i++) {
            bytes32 c = tx_.gasNoteCommitments[i];
            NoteAuth calldata a = tx_.noteAuths[i];
            bytes32 id = noteId(a.depositor, c);
            Note storage note = notes[id];
            if (note.deposited == 0) revert UnknownNote(c);
            if (note.spent) revert NoteAlreadySpent(c);
            for (uint256 j = 0; j < i; j++) {
                if (noteId(tx_.noteAuths[j].depositor, tx_.gasNoteCommitments[j]) == id) revert DuplicateNote(c);
            }
            // Spend authorization: the opening reproduces the commitment and the nullifier, the
            // opened value is the deposit, and the note owner signed this exact transaction.
            bytes32 secret = noteSecret(a.owner, a.salt);
            if (noteCommitment(secret, a.value) != c) revert BadNoteOpening(i);
            if (noteNullifier(secret, id) != tx_.gasNoteNullifiers[i]) revert BadNullifier(i);
            if (a.value != note.deposited) revert NoteValueMismatch(i);
            address signer = _recover(digest, a.v, a.r, a.s);
            if (signer == address(0) || signer != a.owner) revert BadNoteAuth(i);
            v.available += note.remaining;
        }

        // Sweep authorization: each statement's stealth account key signed this exact transaction.
        // The verifier binds each sweep nullifier to its stealth account, so no other key can
        // consume it.
        bytes32 stealthDigest = keccak256(abi.encode(STEALTH_AUTH_DOMAIN, digest));
        for (uint256 i = 0; i < tx_.statements.length; i++) {
            StealthAuth calldata sa = tx_.stealthAuths[i];
            address signer = _recover(stealthDigest, sa.v, sa.r, sa.s);
            if (signer == address(0) || signer != tx_.statements[i].stealthAccount) revert BadStealthAuth(i);
        }

        v.maxCost = maxCost(tx_);
        if (v.available < v.maxCost) revert InsufficientGasNote(v.available, v.maxCost);
        v.scope = APPROVE_BOTH;
    }

    /// @notice Public-mempool admissibility: self-funded, explicit targets, no sponsor frame.
    function publicMempoolAdmissible(FrameTx calldata tx_) external view returns (bool) {
        Validation memory v = approveSelfFunded(tx_);
        return v.scope == APPROVE_BOTH;
    }

    // ---------------------------------------------------------------------
    // Execution model
    // ---------------------------------------------------------------------

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrant();
        _locked = 2;
        _;
        _locked = 1;
    }

    /// @notice Withdraw credited gas-note refunds to msg.sender (pull payment).
    function withdrawRefund() external nonReentrant returns (uint256 amount) {
        amount = _withdrawRefund(msg.sender);
    }

    /// @notice Withdraw credited gas-note refunds of msg.sender to `to`. Lets a sender whose code
    ///         cannot receive ETH (a contract, or an EIP-7702 delegated EOA) still withdraw.
    function withdrawRefund(address to) external nonReentrant returns (uint256 amount) {
        if (to == address(0)) revert ZeroRecipient();
        amount = _withdrawRefund(to);
    }

    function _withdrawRefund(address to) private returns (uint256 amount) {
        amount = refundCredit[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        refundCredit[msg.sender] = 0;
        totalRefundCredit -= amount;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
        emit RefundWithdrawn(msg.sender, to, amount);
    }

    /// @notice Execute a self-funded frame transaction end to end.
    /// @param gasUsed modeled gas actually consumed, clamped to [intrinsic, declared budget]. The fee
    ///        per gas and every frame gas limit are signed by the note owners, so the charge never
    ///        exceeds maxCost(tx) as authorized by them.
    function execute(FrameTx calldata tx_, uint256 gasUsed) external nonReentrant returns (ExecutionResult memory r) {
        Validation memory v = approveSelfFunded(tx_);
        if (v.scope != APPROVE_BOTH) revert ApprovalMissing();
        r.approvedScope = v.scope;
        r.payer = v.payer;
        r.commitmentRoot = v.commitmentRoot;

        nonceOf[v.payer] += 1;

        uint256 budget = intrinsicGas(tx_.frames.length);
        for (uint256 i = 0; i < tx_.frames.length; i++) {
            budget += tx_.frames[i].gasLimit;
        }
        if (gasUsed < intrinsicGas(tx_.frames.length)) gasUsed = intrinsicGas(tx_.frames.length);
        if (gasUsed > budget) gasUsed = budget;
        r.gasUsed = gasUsed;

        uint256 charged = gasUsed * tx_.maxFeePerGas;
        r.chargedCost = charged;

        // Effects before interactions: consume nullifiers and settle notes before any sweep call.
        _settleNotes(tx_, charged, r);
        settledSweeps += tx_.statements.length;

        bool anySweepCommitted = false;
        for (uint256 i = 1; i < tx_.frames.length; i++) {
            Frame calldata f = tx_.frames[i];
            if (f.mode != MODE_SENDER) continue;
            (bool ok,) = f.target.call(f.data);
            emit FrameRan(i, f.mode, f.target, ok);
            if (!ok) {
                // Revert isolation: the sweep frame's effects roll back, gas is still charged.
                r.sweepReverted = true;
                break;
            }
            anySweepCommitted = true;
        }

        // Sweep nullifiers stay fresh only when no sweep frame committed any effect (the first
        // SENDER frame reverted), so that batch can be retried later with a fresh gas note. Once
        // any SENDER frame has committed, earlier frames are not rolled back by a later failure,
        // so the statements are consumed to keep them from being replayed.
        if (anySweepCommitted) {
            VERIFIER.consumeSweeps(tx_.proofRef, tx_.statements, tx_.gasNoteCommitments);
        }

        // Charged gas leaves the contract as the fee payment to the block fee recipient.
        if (charged != 0) {
            (bool okFee,) = block.coinbase.call{value: charged}("");
            if (!okFee) revert EthTransferFailed();
        }
    }

    function _settleNotes(FrameTx calldata tx_, uint256 charged, ExecutionResult memory r) private {
        VERIFIER.consumeGasNotes(tx_.gasNoteNullifiers);

        uint256 remainingCharge = charged;
        uint256 refundTotal = 0;
        for (uint256 i = 0; i < tx_.gasNoteCommitments.length; i++) {
            bytes32 id = noteId(tx_.noteAuths[i].depositor, tx_.gasNoteCommitments[i]);
            Note storage note = notes[id];
            uint256 take = note.remaining < remainingCharge ? note.remaining : remainingCharge;
            uint256 refund = note.remaining - take;
            remainingCharge -= take;
            note.remaining = 0;
            note.spent = true;
            totalRemaining -= take + refund;
            refundTotal += refund;
            emit GasNoteSettled(id, tx_.gasNoteNullifiers[i], take, refund);
        }
        totalCharged += charged;
        totalRefunded += refundTotal;
        r.refundedToNotes = refundTotal;

        // Effects before interactions: credit the unused note balance to the frame sender.
        if (refundTotal != 0) {
            refundCredit[tx_.sender] += refundTotal;
            totalRefundCredit += refundTotal;
        }
        r.sweepsSettled = tx_.statements.length;
    }

    /// @notice Accounting identity: deposited == remaining + charged + refunded,
    ///         and the ETH held equals unspent notes plus unclaimed refund credits.
    function conserved() external view returns (bool) {
        return totalDeposited == totalRemaining + totalCharged + totalRefunded
            && address(this).balance == totalRemaining + totalRefundCredit;
    }
}
