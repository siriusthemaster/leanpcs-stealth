// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title LeanPcsStealthVerifier
/// @notice Reference verifier for 96-byte leanPCS proof references that bind a batch of stealth
///         sweep statements to Privacy Pool gas-note commitments.
/// @dev A proof reference is the 96-byte concatenation
///        commitmentRoot (32) || evalChallenge (32) || openingDigest (32).
///      EIP-8288 carries dependencies as 96-byte (scheme, data_hash, verification_key_hash) triples
///      that a block-level recursive STARK proves. This reference keeps the 96-byte envelope size and
///      reinterprets the three words as a polynomial-commitment-style opening reference:
///        commitmentRoot = keccak256(domain, chainId, verifier, batchRoot, gasNotesRoot, count)
///        evalChallenge  = keccak256(domain, commitmentRoot, batchRoot, gasNotesRoot, count)
///        openingDigest  = keccak256(domain, commitmentRoot, evalChallenge, batchRoot, gasNotesRoot)
///      The contract checks the envelope and the commitment binding. It does not evaluate a FRI
///      polynomial opening; that check belongs to the aggregation layer (see README honest limits).
///
///      Nullifiers are recorded here so that a sweep statement and a gas note can each be consumed once.
///      Only registered consumers (the self-funded frame contract) may record consumption.
///
///      A sweep nullifier is bound to its stealth account:
///        sweepNullifier = keccak256(SWEEP_NULLIFIER_DOMAIN, stealthAccount, stealthId)
///      so a statement for one stealth account can never consume the nullifier of another. The
///      registered consumer must additionally require an authorization by the stealth account key
///      before it calls consumeSweeps (SelfFundedStealthFrame checks a signature over the frame
///      transaction).
contract LeanPcsStealthVerifier {
    uint256 public constant PROOF_REF_BYTES = 96;
    uint256 public constant MAX_BATCH = 8;
    /// @notice Modeled cost of one aggregated leanPCS reference check (draft figure, ~31,680 gas).
    uint256 public constant MODELED_REFERENCE_GAS = 31_680;

    bytes32 public constant SWEEP_LEAF_DOMAIN = keccak256("leanpcs-stealth/sweep-leaf/v1");
    bytes32 public constant GAS_NOTE_LEAF_DOMAIN = keccak256("leanpcs-stealth/gas-note-leaf/v1");
    bytes32 public constant COMMIT_DOMAIN = keccak256("leanpcs-stealth/commitment-root/v1");
    bytes32 public constant CHALLENGE_DOMAIN = keccak256("leanpcs-stealth/eval-challenge/v1");
    bytes32 public constant OPENING_DOMAIN = keccak256("leanpcs-stealth/opening-digest/v1");
    bytes32 public constant SWEEP_NULLIFIER_DOMAIN = keccak256("leanpcs-stealth/sweep-nullifier/v1");

    struct ProofReference {
        bytes32 commitmentRoot;
        bytes32 evalChallenge;
        bytes32 openingDigest;
    }

    /// @notice One stealth sweep statement inside a batch.
    /// @param stealthAccount the stealth account being swept (must be non-zero).
    /// @param destination where swept funds go (must be non-zero).
    /// @param amount swept amount, informational for binding.
    /// @param stealthId commitment to the stealth public key / meta-address material.
    /// @param sweepNullifier one-time nullifier of the stealth output, must equal
    ///        sweepNullifierFor(stealthAccount, stealthId).
    /// @param gasNoteCommitment Privacy Pool gas-note commitment that funds this sweep's gas.
    struct SweepStatement {
        address stealthAccount;
        address destination;
        uint256 amount;
        bytes32 stealthId;
        bytes32 sweepNullifier;
        bytes32 gasNoteCommitment;
    }

    address public immutable REGISTRAR;
    mapping(address => bool) public isConsumer;

    mapping(bytes32 => bool) public sweepNullifierUsed;
    mapping(bytes32 => bool) public gasNoteNullifierUsed;
    mapping(bytes32 => bool) public batchSeen;

    uint256 public consumedSweepNullifiers;
    uint256 public consumedGasNoteNullifiers;
    uint256 public verifiedBatches;

    error BadProofRefLength(uint256 length);
    error EmptyBatch();
    error BatchTooLarge(uint256 length);
    error ZeroStatementField(uint256 index);
    error ZeroGasNoteCommitment(uint256 index);
    error DuplicateInBatch(bytes32 value);
    error CommitmentRootMismatch();
    error EvalChallengeMismatch();
    error OpeningDigestMismatch();
    error SweepNullifierSpent(bytes32 nullifier);
    error GasNoteNullifierSpent(bytes32 nullifier);
    error LengthMismatch();
    error NotRegistrar();
    error NotConsumer();
    error ZeroConsumer();
    error UnboundSweepNullifier(uint256 index);

    event ConsumerRegistered(address indexed consumer);
    event BatchVerified(bytes32 indexed commitmentRoot, uint256 count);
    event SweepNullifierConsumed(bytes32 indexed nullifier);
    event GasNoteNullifierConsumed(bytes32 indexed nullifier);

    constructor() {
        REGISTRAR = msg.sender;
    }

    function registerConsumer(address consumer) external {
        if (msg.sender != REGISTRAR) revert NotRegistrar();
        if (consumer == address(0)) revert ZeroConsumer();
        isConsumer[consumer] = true;
        emit ConsumerRegistered(consumer);
    }

    // ---------------------------------------------------------------------
    // Envelope
    // ---------------------------------------------------------------------

    function decodeProofRef(bytes calldata proofRef) public pure returns (ProofReference memory ref) {
        if (proofRef.length != PROOF_REF_BYTES) revert BadProofRefLength(proofRef.length);
        ref.commitmentRoot = bytes32(proofRef[0:32]);
        ref.evalChallenge = bytes32(proofRef[32:64]);
        ref.openingDigest = bytes32(proofRef[64:96]);
    }

    function encodeProofRef(ProofReference memory ref) public pure returns (bytes memory) {
        return abi.encodePacked(ref.commitmentRoot, ref.evalChallenge, ref.openingDigest);
    }

    // ---------------------------------------------------------------------
    // Merkle roots (binary keccak tree, odd node promoted unchanged)
    // ---------------------------------------------------------------------

    function merkleRoot(bytes32[] memory leaves) public pure returns (bytes32) {
        uint256 n = leaves.length;
        if (n == 0) return bytes32(0);
        while (n > 1) {
            uint256 m = (n + 1) / 2;
            for (uint256 i = 0; i < m; i++) {
                if (2 * i + 1 < n) {
                    leaves[i] = keccak256(abi.encodePacked(leaves[2 * i], leaves[2 * i + 1]));
                } else {
                    leaves[i] = leaves[2 * i];
                }
            }
            n = m;
        }
        return leaves[0];
    }

    /// @notice Canonical sweep nullifier of the stealth output (stealthAccount, stealthId).
    function sweepNullifierFor(address stealthAccount, bytes32 stealthId) public pure returns (bytes32) {
        return keccak256(abi.encode(SWEEP_NULLIFIER_DOMAIN, stealthAccount, stealthId));
    }

    function sweepLeaf(SweepStatement calldata s) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                SWEEP_LEAF_DOMAIN, s.stealthAccount, s.destination, s.amount, s.stealthId, s.sweepNullifier, s.gasNoteCommitment
            )
        );
    }

    function batchRoot(SweepStatement[] calldata statements) public pure returns (bytes32) {
        bytes32[] memory leaves = new bytes32[](statements.length);
        for (uint256 i = 0; i < statements.length; i++) {
            leaves[i] = sweepLeaf(statements[i]);
        }
        return merkleRoot(leaves);
    }

    function gasNotesRoot(bytes32[] calldata commitments) public pure returns (bytes32) {
        bytes32[] memory leaves = new bytes32[](commitments.length);
        for (uint256 i = 0; i < commitments.length; i++) {
            leaves[i] = keccak256(abi.encode(GAS_NOTE_LEAF_DOMAIN, commitments[i]));
        }
        return merkleRoot(leaves);
    }

    /// @notice Derive the canonical proof reference for a batch on this chain and verifier.
    function deriveProofRef(SweepStatement[] calldata statements, bytes32[] calldata commitments)
        public
        view
        returns (ProofReference memory ref)
    {
        bytes32 bRoot = batchRoot(statements);
        bytes32 gRoot = gasNotesRoot(commitments);
        uint256 count = statements.length;
        ref.commitmentRoot =
            keccak256(abi.encode(COMMIT_DOMAIN, block.chainid, address(this), bRoot, gRoot, count));
        ref.evalChallenge = keccak256(abi.encode(CHALLENGE_DOMAIN, ref.commitmentRoot, bRoot, gRoot, count));
        ref.openingDigest =
            keccak256(abi.encode(OPENING_DOMAIN, ref.commitmentRoot, ref.evalChallenge, bRoot, gRoot));
    }

    // ---------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------

    /// @notice Check the 96-byte envelope and its binding to the batch. Does not touch nullifiers.
    function checkBinding(
        bytes calldata proofRef,
        SweepStatement[] calldata statements,
        bytes32[] calldata commitments
    ) public view returns (bytes32 commitmentRoot) {
        ProofReference memory ref = decodeProofRef(proofRef);
        uint256 count = statements.length;
        if (count == 0) revert EmptyBatch();
        if (count > MAX_BATCH) revert BatchTooLarge(count);
        if (commitments.length != count) revert LengthMismatch();

        for (uint256 i = 0; i < count; i++) {
            SweepStatement calldata s = statements[i];
            if (
                s.stealthAccount == address(0) || s.destination == address(0) || s.stealthId == bytes32(0)
                    || s.sweepNullifier == bytes32(0)
            ) revert ZeroStatementField(i);
            if (s.sweepNullifier != sweepNullifierFor(s.stealthAccount, s.stealthId)) revert UnboundSweepNullifier(i);
            if (commitments[i] == bytes32(0) || s.gasNoteCommitment != commitments[i]) {
                revert ZeroGasNoteCommitment(i);
            }
            for (uint256 j = 0; j < i; j++) {
                if (statements[j].sweepNullifier == s.sweepNullifier) revert DuplicateInBatch(s.sweepNullifier);
            }
        }

        ProofReference memory expected = deriveProofRef(statements, commitments);
        if (ref.commitmentRoot != expected.commitmentRoot) revert CommitmentRootMismatch();
        if (ref.evalChallenge != expected.evalChallenge) revert EvalChallengeMismatch();
        if (ref.openingDigest != expected.openingDigest) revert OpeningDigestMismatch();
        return ref.commitmentRoot;
    }

    /// @notice Binding check plus freshness of every sweep nullifier and every gas-note nullifier.
    function checkFresh(
        bytes calldata proofRef,
        SweepStatement[] calldata statements,
        bytes32[] calldata commitments,
        bytes32[] calldata gasNoteNullifiers
    ) public view returns (bytes32 commitmentRoot) {
        commitmentRoot = checkBinding(proofRef, statements, commitments);
        if (gasNoteNullifiers.length != statements.length) revert LengthMismatch();
        for (uint256 i = 0; i < statements.length; i++) {
            bytes32 sn = statements[i].sweepNullifier;
            if (sweepNullifierUsed[sn]) revert SweepNullifierSpent(sn);
            bytes32 gn = gasNoteNullifiers[i];
            if (gn == bytes32(0)) revert ZeroGasNoteCommitment(i);
            if (gasNoteNullifierUsed[gn]) revert GasNoteNullifierSpent(gn);
            for (uint256 j = 0; j < i; j++) {
                if (gasNoteNullifiers[j] == gn) revert DuplicateInBatch(gn);
            }
        }
    }

    /// @notice Record consumption of the gas-note nullifiers of a batch whose binding was checked.
    ///         Gas is paid whether or not the sweep frames succeed, so these are always consumed.
    function consumeGasNotes(bytes32[] calldata gasNoteNullifiers) external {
        if (!isConsumer[msg.sender]) revert NotConsumer();
        for (uint256 i = 0; i < gasNoteNullifiers.length; i++) {
            bytes32 gn = gasNoteNullifiers[i];
            if (gasNoteNullifierUsed[gn]) revert GasNoteNullifierSpent(gn);
            gasNoteNullifierUsed[gn] = true;
            emit GasNoteNullifierConsumed(gn);
        }
        consumedGasNoteNullifiers += gasNoteNullifiers.length;
    }

    /// @notice Record consumption of the sweep nullifiers of a successfully executed batch.
    /// @dev The commitment root is re-derived here from the checked binding instead of being taken
    ///      from the caller, so batchSeen and verifiedBatches only ever count bound batches.
    function consumeSweeps(bytes calldata proofRef, SweepStatement[] calldata statements, bytes32[] calldata commitments)
        external
    {
        if (!isConsumer[msg.sender]) revert NotConsumer();
        bytes32 commitmentRoot = checkBinding(proofRef, statements, commitments);
        for (uint256 i = 0; i < statements.length; i++) {
            bytes32 sn = statements[i].sweepNullifier;
            if (sweepNullifierUsed[sn]) revert SweepNullifierSpent(sn);
            sweepNullifierUsed[sn] = true;
            emit SweepNullifierConsumed(sn);
        }
        consumedSweepNullifiers += statements.length;
        batchSeen[commitmentRoot] = true;
        verifiedBatches += 1;
        emit BatchVerified(commitmentRoot, statements.length);
    }
}
