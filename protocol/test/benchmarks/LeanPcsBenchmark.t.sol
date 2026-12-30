// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {LeanPcsStealthVerifier} from "../../src/LeanPcsStealthVerifier.sol";
import {SelfFundedStealthFrame} from "../../src/SelfFundedStealthFrame.sol";
import {FrameTxBuilder, SweepTarget} from "../helpers/FrameTxBuilder.sol";

/// @dev Gas benchmarks for a single sweep versus a batch of 8 sweeps.
///      "execution gas" is the gas of the external call itself (excludes the 21,000 intrinsic cost
///      and calldata costs of a real transaction envelope unless stated).
contract LeanPcsBenchmarkTest is Test {
    LeanPcsStealthVerifier internal verifier;
    SelfFundedStealthFrame internal frames;
    FrameTxBuilder internal builder;
    SweepTarget internal sweepTarget;
    address internal sender = address(0x5E4D);

    function setUp() public {
        verifier = new LeanPcsStealthVerifier();
        frames = new SelfFundedStealthFrame(verifier);
        verifier.registerConsumer(address(frames));
        builder = new FrameTxBuilder(verifier, frames);
        sweepTarget = new SweepTarget();
    }

    function _tx(uint256 n, uint256 salt) internal returns (SelfFundedStealthFrame.FrameTx memory tx_) {
        FrameTxBuilder.NoteSeed[] memory seeds = new FrameTxBuilder.NoteSeed[](n);
        for (uint256 i = 0; i < n; i++) {
            seeds[i] = FrameTxBuilder.NoteSeed({
                ownerKey: _key(keccak256(abi.encode("bench-owner", salt, i))),
                salt: keccak256(abi.encode("bench", salt, i)),
                value: 1 ether
            });
            vm.deal(address(this), 1 ether);
            frames.depositGasNote{value: 1 ether}(builder.commitmentOf(seeds[i]));
        }
        (LeanPcsStealthVerifier.SweepStatement[] memory st, bytes32[] memory c, bytes32[] memory nn) =
            builder.statements(n, salt, seeds);
        tx_.chainId = block.chainid;
        tx_.nonce = frames.nonceOf(vm.addr(seeds[0].ownerKey));
        tx_.sender = sender;
        tx_.maxFeePerGas = 1 gwei;
        tx_.proofRef = builder.proofRef(st, c);
        tx_.statements = st;
        tx_.gasNoteCommitments = c;
        tx_.gasNoteNullifiers = nn;
        tx_.frames = builder.frames(address(sweepTarget), 1);
        tx_.noteAuths = builder.authorize(tx_, seeds);
        tx_.stealthAuths = builder.authorizeStealth(tx_);
    }

    function _key(bytes32 seed) internal pure returns (uint256) {
        return (uint256(seed) % (0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 - 1)) + 1;
    }


    function _measureBinding(uint256 n, uint256 salt) internal returns (uint256 used) {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, salt);
        uint256 g = gasleft();
        verifier.checkBinding(tx_.proofRef, tx_.statements, tx_.gasNoteCommitments);
        used = g - gasleft();
    }

    function _measureFresh(uint256 n, uint256 salt) internal returns (uint256 used) {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, salt);
        uint256 g = gasleft();
        verifier.checkFresh(tx_.proofRef, tx_.statements, tx_.gasNoteCommitments, tx_.gasNoteNullifiers);
        used = g - gasleft();
    }

    function _measureApprove(uint256 n, uint256 salt) internal returns (uint256 used) {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, salt);
        uint256 g = gasleft();
        frames.approveSelfFunded(tx_);
        used = g - gasleft();
    }

    function _measureExecute(uint256 n, uint256 salt) internal returns (uint256 used) {
        SelfFundedStealthFrame.FrameTx memory tx_ = _tx(n, salt);
        uint256 g = gasleft();
        frames.execute(tx_, 100_000);
        used = g - gasleft();
    }

    function test_benchmark_gasTable() public {
        // warm storage/account access so single and batch are compared on warm paths
        _measureExecute(1, 900);

        uint256 bind1 = _measureBinding(1, 901);
        uint256 bind8 = _measureBinding(8, 902);
        uint256 fresh1 = _measureFresh(1, 903);
        uint256 fresh8 = _measureFresh(8, 904);
        uint256 approve1 = _measureApprove(1, 905);
        uint256 approve8 = _measureApprove(8, 906);
        uint256 exec1 = _measureExecute(1, 907);
        uint256 exec8 = _measureExecute(8, 908);

        console2.log("BENCH binding_single", bind1);
        console2.log("BENCH binding_batch8", bind8);
        console2.log("BENCH fresh_single", fresh1);
        console2.log("BENCH fresh_batch8", fresh8);
        console2.log("BENCH approve_single", approve1);
        console2.log("BENCH approve_batch8", approve8);
        console2.log("BENCH execute_single", exec1);
        console2.log("BENCH execute_batch8", exec8);
        console2.log("BENCH execute_single_per_sweep", exec1);
        console2.log("BENCH execute_batch8_per_sweep", exec8 / 8);
        console2.log("BENCH modeled_reference_gas", verifier.MODELED_REFERENCE_GAS());

        assertGt(bind1, 0);
        assertGt(exec8, exec1);
    }
}
