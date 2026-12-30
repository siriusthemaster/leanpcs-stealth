// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";

contract SweepTarget {
    uint256 public sweeps;
    bool public shouldRevert;

    function setRevert(bool v) external {
        shouldRevert = v;
    }

    function sweep(address to, uint256 amount) external {
        if (shouldRevert) revert("sweep failed");
        sweeps += to == address(0) ? 0 : amount > 0 ? 1 : 1;
    }
}

/// @dev Builds canonical frame transactions and proof references for tests.
///      The depositor of every note defaults to the caller (msg.sender), which is the contract that
///      both deposits the notes and calls this builder. Stealth account keys are disposable test keys
///      derived from the statement's stealthId (stealthKeyOf).
contract FrameTxBuilder {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    LeanPcsStealthVerifier public immutable VERIFIER;
    SelfFundedStealthFrame public immutable FRAMES;

    /// @dev ownerKey is a disposable test key; the note secret is noteSecret(vm.addr(ownerKey), salt).
    struct NoteSeed {
        uint256 ownerKey;
        bytes32 salt;
        uint256 value;
    }

    function ownerOf(NoteSeed memory seed) public pure returns (address) {
        return vm.addr(seed.ownerKey);
    }

    function secretOf(NoteSeed memory seed) public view returns (bytes32) {
        return FRAMES.noteSecret(vm.addr(seed.ownerKey), seed.salt);
    }

    function commitmentOf(NoteSeed memory seed) public view returns (bytes32) {
        return FRAMES.noteCommitment(secretOf(seed), seed.value);
    }

    /// @notice Nullifier of `seed` deposited by `depositor`.
    function nullifierOf(NoteSeed memory seed, address depositor) public view returns (bytes32) {
        return FRAMES.noteNullifier(secretOf(seed), FRAMES.noteId(depositor, commitmentOf(seed)));
    }

    /// @notice Disposable stealth account key for a stealthId (test only).
    function stealthKeyOf(bytes32 stealthId) public pure returns (uint256) {
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        return uint256(keccak256(abi.encode("stealth-key", stealthId))) % (n - 1) + 1;
    }

    /// @notice Stealth account controlled by stealthKeyOf(stealthId).
    function stealthAccountOf(bytes32 stealthId) public pure returns (address) {
        return vm.addr(stealthKeyOf(stealthId));
    }

    /// @notice Sign frameTxDigest(tx_) with each note owner key, in note order. Depositor: msg.sender.
    function authorize(SelfFundedStealthFrame.FrameTx memory tx_, NoteSeed[] memory seeds)
        public
        view
        returns (SelfFundedStealthFrame.NoteAuth[] memory auths)
    {
        return authorizeFrom(tx_, seeds, msg.sender);
    }

    function authorizeFrom(SelfFundedStealthFrame.FrameTx memory tx_, NoteSeed[] memory seeds, address depositor)
        public
        view
        returns (SelfFundedStealthFrame.NoteAuth[] memory auths)
    {
        bytes32 digest = FRAMES.frameTxDigest(tx_);
        auths = new SelfFundedStealthFrame.NoteAuth[](seeds.length);
        for (uint256 i = 0; i < seeds.length; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(seeds[i].ownerKey, digest);
            auths[i] = SelfFundedStealthFrame.NoteAuth({
                owner: vm.addr(seeds[i].ownerKey),
                salt: seeds[i].salt,
                value: seeds[i].value,
                depositor: depositor,
                v: v,
                r: r,
                s: s
            });
        }
    }

    /// @notice Sign stealthAuthDigest(tx_) with each statement's stealth account key.
    function authorizeStealth(SelfFundedStealthFrame.FrameTx memory tx_)
        public
        view
        returns (SelfFundedStealthFrame.StealthAuth[] memory auths)
    {
        bytes32 digest = FRAMES.stealthAuthDigest(tx_);
        auths = new SelfFundedStealthFrame.StealthAuth[](tx_.statements.length);
        for (uint256 i = 0; i < tx_.statements.length; i++) {
            uint256 key = stealthKeyOf(tx_.statements[i].stealthId);
            require(vm.addr(key) == tx_.statements[i].stealthAccount, "unknown stealth key");
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
            auths[i] = SelfFundedStealthFrame.StealthAuth({v: v, r: r, s: s});
        }
    }

    constructor(LeanPcsStealthVerifier v, SelfFundedStealthFrame f) {
        VERIFIER = v;
        FRAMES = f;
    }

    function statements(uint256 n, uint256 salt, NoteSeed[] memory seeds)
        public
        view
        returns (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory commitments, bytes32[] memory nullifiers)
    {
        bytes32[] memory secrets = new bytes32[](n);
        uint256[] memory values = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            secrets[i] = secretOf(seeds[i]);
            values[i] = seeds[i].value;
        }
        return statementsFromSecrets(n, salt, secrets, values, msg.sender);
    }

    /// @notice Statements from raw note secrets deposited by `depositor` (also used by the parity
    ///         vector export).
    function statementsFromSecrets(
        uint256 n,
        uint256 salt,
        bytes32[] memory secrets,
        uint256[] memory values,
        address depositor
    )
        public
        view
        returns (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory commitments, bytes32[] memory nullifiers)
    {
        st = new LeanPcsStealthVerifier.SweepStatement[](n);
        commitments = new bytes32[](n);
        nullifiers = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            commitments[i] = FRAMES.noteCommitment(secrets[i], values[i]);
            nullifiers[i] = FRAMES.noteNullifier(secrets[i], FRAMES.noteId(depositor, commitments[i]));
            bytes32 stealthId = keccak256(abi.encode("id", salt, i));
            address stealthAccount = stealthAccountOf(stealthId);
            st[i] = LeanPcsStealthVerifier.SweepStatement({
                stealthAccount: stealthAccount,
                destination: address(uint160(uint256(keccak256(abi.encode("dest", salt, i))))),
                amount: 1 ether + i,
                stealthId: stealthId,
                sweepNullifier: VERIFIER.sweepNullifierFor(stealthAccount, stealthId),
                gasNoteCommitment: commitments[i]
            });
        }
    }

    function proofRef(LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory commitments)
        public
        view
        returns (bytes memory)
    {
        LeanPcsStealthVerifier.ProofReference memory ref = VERIFIER.deriveProofRef(st, commitments);
        return VERIFIER.encodeProofRef(ref);
    }

    function frames(address sweepTarget, uint256 senderFrames)
        public
        view
        returns (SelfFundedStealthFrame.Frame[] memory fr)
    {
        fr = new SelfFundedStealthFrame.Frame[](senderFrames + 2);
        fr[0] = SelfFundedStealthFrame.Frame({
            mode: FRAMES.MODE_VERIFY(),
            flags: FRAMES.APPROVE_BOTH(),
            target: address(FRAMES),
            gasLimit: 200_000,
            value: 0,
            data: ""
        });
        for (uint256 i = 0; i < senderFrames; i++) {
            fr[i + 1] = SelfFundedStealthFrame.Frame({
                mode: FRAMES.MODE_SENDER(),
                flags: 0,
                target: sweepTarget,
                gasLimit: 100_000,
                value: 0,
                data: abi.encodeCall(SweepTarget.sweep, (address(0xD35), 1 ether))
            });
        }
        fr[senderFrames + 1] = SelfFundedStealthFrame.Frame({
            mode: FRAMES.MODE_DEFAULT(),
            flags: 0,
            target: address(FRAMES),
            gasLimit: 150_000,
            value: 0,
            data: ""
        });
    }
}
