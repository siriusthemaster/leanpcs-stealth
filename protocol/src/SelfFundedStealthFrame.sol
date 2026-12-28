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
    bytes32 public constant NOTE_NULLIFIER_DOMAIN = keccak256("leanpcs-stealth/gas-note-nullifier/v1");

    struct Frame {
        uint8 mode;
        uint8 flags;
        address target;
        uint256 gasLimit;
        uint256 value;
        bytes data;
    }

    struct FrameTx {
        uint256 chainId;
        uint256 nonce;
        address sender;
        uint256 maxFeePerGas;
        bytes proofRef;
        LeanPcsStealthVerifier.SweepStatement[] statements;
        bytes32[] gasNoteCommitments;
        bytes32[] gasNoteNullifiers;
        Frame[] frames;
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

    mapping(bytes32 => Note) public notes;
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

    event GasNoteDeposited(bytes32 indexed commitment, uint256 value);
    event GasNoteSettled(bytes32 indexed commitment, bytes32 indexed nullifier, uint256 charged, uint256 refunded);
    event RefundWithdrawn(address indexed account, uint256 amount);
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

    function noteNullifier(bytes32 secret) public pure returns (bytes32) {
        return keccak256(abi.encode(NOTE_NULLIFIER_DOMAIN, secret));
    }

    /// @notice Pre-deposit ETH into an unlinked gas note.
    function depositGasNote(bytes32 commitment) external payable {
        if (commitment == bytes32(0)) revert ZeroCommitment();
        if (msg.value == 0) revert ZeroDeposit();
        if (notes[commitment].deposited != 0) revert CommitmentExists();
        notes[commitment] = Note({deposited: msg.value, remaining: msg.value, spent: false});
        totalDeposited += msg.value;
        totalRemaining += msg.value;
        emit GasNoteDeposited(commitment, msg.value);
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

    /// @notice Modeled payer of a self-funded transaction: derived from the gas-note commitment,
    ///         never an external paymaster. The low 160 bits of the commitment.
    function notePayer(bytes32 commitment) public pure returns (address) {
        return address(uint160(uint256(commitment)));
    }

    // ---------------------------------------------------------------------
    // VERIFY frame (STATICCALL model, no writes)
    // ---------------------------------------------------------------------

    /// @notice APPROVE-style validation. View only, mirroring STATICCALL validation frames.
    function approveSelfFunded(FrameTx calldata tx_) public view returns (Validation memory v) {
        if (tx_.chainId != block.chainid) revert ChainMismatch();
        checkFrames(tx_);
        if (nonceOf[tx_.sender] != tx_.nonce) revert Replay(nonceOf[tx_.sender], tx_.nonce);

        v.commitmentRoot = VERIFIER.checkFresh(
            tx_.proofRef, tx_.statements, tx_.gasNoteCommitments, tx_.gasNoteNullifiers
        );

        uint256 count = tx_.gasNoteCommitments.length;
        if (tx_.gasNoteNullifiers.length != count) revert LengthMismatch();
        for (uint256 i = 0; i < count; i++) {
            bytes32 c = tx_.gasNoteCommitments[i];
            Note storage note = notes[c];
            if (note.deposited == 0) revert UnknownNote(c);
            if (note.spent) revert NoteAlreadySpent(c);
            for (uint256 j = 0; j < i; j++) {
                if (tx_.gasNoteCommitments[j] == c) revert DuplicateNote(c);
            }
            v.available += note.remaining;
        }
        v.maxCost = maxCost(tx_);
        if (v.available < v.maxCost) revert InsufficientGasNote(v.available, v.maxCost);
        v.scope = APPROVE_BOTH;
        v.payer = notePayer(tx_.gasNoteCommitments[0]);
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

    /// @notice Withdraw credited gas-note refunds (pull payment).
    function withdrawRefund() external nonReentrant returns (uint256 amount) {
        amount = refundCredit[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        refundCredit[msg.sender] = 0;
        totalRefundCredit -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
        emit RefundWithdrawn(msg.sender, amount);
    }

    /// @notice Execute a self-funded frame transaction end to end.
    /// @param gasUsed modeled gas actually consumed, capped at the declared budget.
    function execute(FrameTx calldata tx_, uint256 gasUsed) external nonReentrant returns (ExecutionResult memory r) {
        Validation memory v = approveSelfFunded(tx_);
        if (v.scope != APPROVE_BOTH) revert ApprovalMissing();
        r.approvedScope = v.scope;
        r.payer = v.payer;
        r.commitmentRoot = v.commitmentRoot;

        nonceOf[tx_.sender] += 1;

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
        }

        // Sweep nullifiers are consumed only when every sweep frame succeeded, so a reverted
        // sweep can be retried later with a fresh gas note.
        if (!r.sweepReverted) {
            VERIFIER.consumeSweeps(r.commitmentRoot, tx_.statements);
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
            bytes32 c = tx_.gasNoteCommitments[i];
            Note storage note = notes[c];
            uint256 take = note.remaining < remainingCharge ? note.remaining : remainingCharge;
            uint256 refund = note.remaining - take;
            remainingCharge -= take;
            note.remaining = 0;
            note.spent = true;
            totalRemaining -= take + refund;
            refundTotal += refund;
            emit GasNoteSettled(c, tx_.gasNoteNullifiers[i], take, refund);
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
