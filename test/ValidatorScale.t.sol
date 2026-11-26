pragma solidity 0.8.19;

// SPDX-License-Identifier: GPL-3.0-only

import "forge-std/Test.sol";
import {DepositContract} from "contracts/mock/EthDeposit.sol";
import {LsdToken} from "contracts/LsdToken.sol";
import {NodeDeposit} from "contracts/NodeDeposit.sol";
import {UserDeposit} from "contracts/UserDeposit.sol";
import {NetworkWithdraw} from "contracts/NetworkWithdraw.sol";
import {NetworkBalances} from "contracts/NetworkBalances.sol";
import {NetworkProposal} from "contracts/NetworkProposal.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @notice Validator-count scaling investigation for the LSD system.
/// Mirrors live PulseChain mainnet config (block 27,326,175):
///   soloNodeDepositAmount = 12_000_000 PLS, trustNodePubkeyNumberLimit = 300,
///   3 voters / threshold 2, withdrawCycleSeconds = 86400.
/// Gas figures are execution gas (gasleft delta around external calls).
/// On-chain tx total = execution + intrinsic (21k base + calldata); intrinsic
/// per validator is measured exactly in test_DepositScaling.
contract ValidatorScaleTest is Test {
    DepositContract dep;
    UserDeposit ud;
    LsdToken lt;
    NodeDeposit nd;
    NetworkProposal np;
    NetworkWithdraw nw;
    NetworkBalances nb;

    address admin = address(4);
    address v1 = address(1);
    address v2 = address(2);
    address v3 = address(3);
    address solo = address(0xA11CE);
    address solo2 = address(0xB0B);
    address trust = address(0x7B057);

    bytes constant WC = hex"0100000000000000000000001f082785ca889388ce523bf3de6781e40b99b060";
    uint256 constant SOLO_AMT = 12_000_000 ether;
    uint256 constant TRUST_LIMIT = 300;
    string constant CSV = "scale_results.csv";

    function setUp() public {
        dep = new DepositContract();
        lt = new LsdToken("vPLS", "vPLS");
        ud = UserDeposit(address(new ERC1967Proxy(address(new UserDeposit()), "")));
        nd = NodeDeposit(address(new ERC1967Proxy(address(new NodeDeposit()), "")));
        np = NetworkProposal(address(new ERC1967Proxy(address(new NetworkProposal()), "")));
        nb = NetworkBalances(address(new ERC1967Proxy(address(new NetworkBalances()), "")));
        nw = NetworkWithdraw(payable(address(new ERC1967Proxy(address(new NetworkWithdraw()), ""))));

        address[] memory vs = new address[](3);
        vs[0] = v1; vs[1] = v2; vs[2] = v3;
        np.init(vs, 2, admin, admin);
        nb.init(address(np));
        nd.init(address(ud), address(dep), address(np), WC);
        ud.init(address(lt), address(nd), address(nw), address(np), address(nb));
        nw.init(address(lt), address(ud), address(np), address(nb), address(0xFEE), address(0xFAC));

        vm.startPrank(admin);
        nd.setSoloNodeDepositAmount(SOLO_AMT);
        nd.setTrustNodePubkeyLimit(TRUST_LIMIT);
        vm.stopPrank();

        vm.deal(solo, 1e30);
        vm.deal(solo2, 1e30);
        vm.deal(address(ud), 1e30);

        vm.writeFile(CSV, "test,variant,param,count,gas,extra\n");
    }

    // ---------------- helpers ----------------

    function _slice(bytes memory b, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; i++) out[i] = b[start + i];
    }

    function _root(bytes memory pk, bytes memory sig, uint256 amtWei) internal pure returns (bytes32) {
        uint64 gweiAmt = uint64(amtWei / 1 gwei);
        bytes memory le = new bytes(8);
        for (uint256 i; i < 8; i++) le[i] = bytes1(uint8(gweiAmt >> (8 * i))); // little-endian
        bytes32 pkRoot = sha256(abi.encodePacked(pk, bytes16(0)));
        bytes32 sigRoot = sha256(abi.encodePacked(
            sha256(_slice(sig, 0, 64)),
            sha256(abi.encodePacked(_slice(sig, 64, 32), bytes32(0)))
        ));
        return sha256(abi.encodePacked(sha256(abi.encodePacked(pkRoot, WC)), sha256(abi.encodePacked(le, bytes24(0), sigRoot))));
    }

    uint256 genSeed = 1;
    function _gen(uint256 n, uint256 amtWei)
        internal
        returns (bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots)
    {
        pks = new bytes[](n);
        sigs = new bytes[](n);
        roots = new bytes32[](n);
        for (uint256 i; i < n; i++) {
            uint256 id = genSeed + i;
            bytes memory pk = new bytes(48);
            bytes memory sg = new bytes(96);
            for (uint256 j; j < 48; j++) pk[j] = 0xcd;
            for (uint256 j; j < 96; j++) sg[j] = 0x22;
            pk[0] = 0xab;
            sg[0] = 0x11;
            for (uint256 j; j < 8; j++) {
                pk[8 - j] = bytes1(uint8(id >> (8 * j)));
                sg[8 - j] = bytes1(uint8(id >> (8 * j)));
            }
            pks[i] = pk;
            sigs[i] = sg;
            roots[i] = _root(pk, sg, amtWei);
        }
    }

    function _depositBatch(address from, uint256 n) internal returns (uint256 gasUsed) {
        (bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots) = _gen(n, SOLO_AMT);
        genSeed += n;
        gasUsed = this.extDeposit(from, pks, sigs, roots, n * SOLO_AMT);
    }

    /// @dev external self-call => fresh EVM frame (clean memory), so gasleft
    /// deltas reflect only the measured operation, not test-frame memory growth.
    function extDeposit(address from, bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots, uint256 val)
        external
        returns (uint256)
    {
        uint256 g0 = gasleft();
        vm.prank(from);
        nd.deposit{value: val}(pks, sigs, roots);
        return g0 - gasleft();
    }

    function extView(address nodeAddr) external view returns (uint256) {
        uint256 g0 = gasleft();
        nd.getPubkeysOfNode(nodeAddr);
        return g0 - gasleft();
    }

    function _viewGas(address nodeAddr) internal view returns (uint256) {
        return this.extView(nodeAddr);
    }

    function _row(string memory t, string memory variant, uint256 param, uint256 count, uint256 gas, string memory extra) internal {
        vm.writeLine(CSV, string.concat(t, ",", variant, ",", vm.toString(param), ",", vm.toString(count), ",", vm.toString(gas), ",", extra));
    }

    // ---------------- 1. deposit scaling ----------------

    function test_DepositScaling() public {
        // batch-size sweep
        _row("deposit", "batch", 1, 1, _depositBatch(solo, 1), "");
        _row("deposit", "batch", 10, 10, _depositBatch(solo, 10), "");
        _row("deposit", "batch", 50, 50, _depositBatch(solo, 50), "");
        uint256 g100 = _depositBatch(solo, 100);
        _row("deposit", "batch", 100, 100, g100, "");

        // exact intrinsic calldata cost of a 100-batch (worst case, mostly non-zero bytes)
        {
            (bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots) = _gen(100, SOLO_AMT);
            bytes memory cd = abi.encodeWithSelector(nd.deposit.selector, pks, sigs, roots);
            uint256 nonzero; uint256 zero;
            for (uint256 i; i < cd.length; i++) {
                if (cd[i] == 0) zero++; else nonzero++;
            }
            uint256 intrinsic = 21000 + nonzero * 16 + zero * 4;
            _row("deposit", "intrinsic100", cd.length, 100, intrinsic, string.concat("nz=", vm.toString(nonzero)));
            genSeed += 100;
        }

        // scale to 12,000+ in batches of 100 (clean frames: no measurement pollution)
        uint256[10] memory cps = [uint256(561), 1061, 2061, 3061, 4061, 5061, 6061, 8061, 10061, 12061];
        uint256 cpIdx;
        uint256 count = 161;
        uint256 firstGas = g100;
        uint256 lastGas;
        while (count <= 12000) {
            uint256 g = _depositBatch(solo, 100);
            count += 100;
            lastGas = g;
            if (cpIdx < cps.length && count >= cps[cpIdx]) {
                uint256 vg = _viewGas(solo);
                _row("deposit", "scaleBatch100", 100, count, g, "");
                _row("view", "getPubkeysOfNode", 0, count, vg, "");
                cpIdx++;
            }
        }
        _row("deposit", "firstBatch100", 100, 161, firstGas, "");
        _row("deposit", "lastBatch100", 100, count, lastGas, "");
        if (lastGas >= firstGas) _row("deposit", "driftBps", 100, count, (lastGas - firstGas) * 10000 / firstGas, "bps");

        // --- flatness check: fresh node's first 100-batch at network scale 12k ---
        uint256 gFreshNode = _depositBatch(solo2, 100);
        _row("deposit", "freshNodeAtScale", 100, count, gFreshNode, "");
    }

    // ---------------- 2. stake flow scaling ----------------

    function _voteMatch(bytes memory pk) internal returns (uint256 gRecord, uint256 gExec) {
        bytes memory cd = abi.encodeWithSelector(NodeDeposit.voteWithdrawCredentials.selector, pk, true);
        uint256 g0 = gasleft();
        vm.prank(v1);
        np.execProposal(address(nd), cd, 0);
        gRecord = g0 - gasleft();
        g0 = gasleft();
        vm.prank(v2);
        np.execProposal(address(nd), cd, 0);
        gExec = g0 - gasleft();
    }

    function _batchVote(bytes[] memory pks) internal returns (uint256 gRecord, uint256 gExec) {
        uint256 n = pks.length;
        address[] memory tos = new address[](n);
        bytes[] memory cds = new bytes[](n);
        uint256[] memory factors = new uint256[](n);
        for (uint256 i; i < n; i++) {
            tos[i] = address(nd);
            cds[i] = abi.encodeWithSelector(NodeDeposit.voteWithdrawCredentials.selector, pks[i], true);
            factors[i] = 0;
        }
        uint256 g0 = gasleft();
        vm.prank(v1);
        np.batchExecProposals(tos, cds, factors);
        gRecord = g0 - gasleft();
        g0 = gasleft();
        vm.prank(v2);
        np.batchExecProposals(tos, cds, factors);
        gExec = g0 - gasleft();
    }

    function test_StakeFlowScaling() public {
        // 300 validators for solo2
        uint256 total = 300;
        (bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots) = _gen(total, SOLO_AMT);
        for (uint256 b; b < total; b += 100) {
            bytes[] memory bp = new bytes[](100);
            bytes[] memory bs = new bytes[](100);
            bytes32[] memory br = new bytes32[](100);
            for (uint256 i; i < 100; i++) { bp[i] = pks[b + i]; bs[i] = sigs[b + i]; br[i] = roots[b + i]; }
            vm.prank(solo2);
            nd.deposit{value: 100 * SOLO_AMT}(bp, bs, br);
        }

        // single-vote gas (record + execute)
        (uint256 gRec, uint256 gExec) = _voteMatch(pks[0]);
        _row("vote", "singleRecord", 0, 1, gRec, "");
        _row("vote", "singleExecute", 0, 1, gExec, "");

        // batch-vote gas at 10 / 50 / 100 (record + execute sides)
        uint256 idx = 1;
        uint256[3] memory vbs = [uint256(10), 50, 100];
        for (uint256 s; s < vbs.length; s++) {
            uint256 bs2 = vbs[s];
            if (idx + bs2 > total) break;
            bytes[] memory slice = new bytes[](bs2);
            for (uint256 i; i < bs2; i++) slice[i] = pks[idx + i];
            (uint256 gr, uint256 ge) = _batchVote(slice);
            _row("vote", "batchRecord", bs2, bs2, gr, "");
            _row("vote", "batchExecute", bs2, bs2, ge, "");
            idx += bs2;
        }
        // approve the rest
        while (idx < total) {
            uint256 rem = total - idx;
            uint256 take = rem > 100 ? 100 : rem;
            bytes[] memory slice = new bytes[](take);
            for (uint256 i; i < take; i++) slice[i] = pks[idx + i];
            _batchVote(slice);
            idx += take;
        }

        // stake batches 10 / 50 / 100 (need fresh roots for 20M PLS top-up amount)
        uint256 sIdx = 0;
        uint256[3] memory sbs = [uint256(10), 50, 100];
        for (uint256 s; s < sbs.length; s++) {
            uint256 bs2 = sbs[s];
            uint256 topup = 32_000_000 ether - SOLO_AMT;
            bytes[] memory bp = new bytes[](bs2);
            bytes[] memory bss = new bytes[](bs2);
            bytes32[] memory br = new bytes32[](bs2);
            for (uint256 i; i < bs2; i++) {
                bp[i] = pks[sIdx + i];
                bss[i] = sigs[sIdx + i];
                br[i] = _root(bp[i], bss[i], topup);
            }
            uint256 g0 = gasleft();
            vm.prank(solo2);
            nd.stake(bp, bss, br);
            uint256 g = g0 - gasleft();
            _row("stake", "batch", bs2, bs2, g, "");
            sIdx += bs2;
        }
        // stake remaining in 100s
        while (sIdx < total) {
            uint256 rem = total - sIdx;
            uint256 take = rem > 100 ? 100 : rem;
            uint256 topup = 32_000_000 ether - SOLO_AMT;
            bytes[] memory bp = new bytes[](take);
            bytes[] memory bss = new bytes[](take);
            bytes32[] memory br = new bytes32[](take);
            for (uint256 i; i < take; i++) {
                bp[i] = pks[sIdx + i];
                bss[i] = sigs[sIdx + i];
                br[i] = _root(bp[i], bss[i], topup);
            }
            uint256 g0 = gasleft();
            vm.prank(solo2);
            nd.stake(bp, bss, br);
            uint256 g = g0 - gasleft();
            if (take == 100) _row("stake", "batchLater", 100, sIdx + take, g, "");
            sIdx += take;
        }
    }

    // ---------------- 3. trust deposit batch (comparison) ----------------

    function test_TrustDepositBatch() public {
        vm.prank(admin);
        nd.addTrustNode(trust);
        (bytes[] memory pks, bytes[] memory sigs, bytes32[] memory roots) = _gen(100, 1_000_000 ether);
        uint256 g0 = gasleft();
        vm.prank(trust);
        nd.deposit(pks, sigs, roots);
        _row("depositTrust", "batch", 100, 100, g0 - gasleft(), "");
        // limit check: trust node at 300 cap; 201 more must revert
        (bytes[] memory p2, bytes[] memory s2, bytes32[] memory r2) = _gen(201, 1_000_000 ether);
        vm.prank(trust);
        vm.expectRevert(); // PubkeyNumberOverLimit at 301 > 300
        nd.deposit(p2, s2, r2);
        _row("depositTrust", "limitRevert", 201, 100, 0, "301>300 reverts as expected");
    }

    // ---------------- 4. ejection scaling ----------------

    function test_EjectionScaling() public {
        vm.warp(86400 * 100); // currentWithdrawCycle = 100
        uint256[] memory sizes = new uint256[](8);
        sizes[0] = 10; sizes[1] = 100; sizes[2] = 500; sizes[3] = 1000;
        sizes[4] = 1300; sizes[5] = 1600; sizes[6] = 2000; sizes[7] = 2500;
        uint256 cycle = 100;
        for (uint256 s; s < sizes.length; s++) {
            uint256 n = sizes[s];
            uint256[] memory list = new uint256[](n);
            for (uint256 i; i < n; i++) list[i] = 7000 + i;
            uint256 wc = cycle - 1;
            uint256 esc = cycle - 2;
            bytes memory cd = abi.encodeWithSelector(NetworkWithdraw.notifyValidatorExit.selector, wc, esc, list);
            // voter 1 records
            vm.prank(v1);
            (bool ok1,) = address(np).call(abi.encodeWithSelector(NetworkProposal.execProposal.selector, address(nw), cd, uint256(0)));
            // voter 2 executes (measure)
            uint256 g0 = gasleft();
            vm.prank(v2);
            (bool ok2,) = address(np).call(abi.encodeWithSelector(NetworkProposal.execProposal.selector, address(nw), cd, uint256(0)));
            uint256 g = g0 - gasleft();
            _row("eject", ok2 ? "notifyExit" : "notifyExitREVERT", n, n, g, ok1 ? "" : "v1fail");
            vm.warp(86400 * (++cycle));
        }
    }

    // ---------------- 5. single-element getter gas (alternative enumeration) ----------------

    function test_SinglePubkeyGetter() public {
        _depositBatch(solo2, 1);
        bytes memory pk = nd.getPubkeysOfNode(solo2)[0];
        uint256 g0 = gasleft();
        nd.pubkeyInfoOf(pk);
        _row("view", "pubkeyInfoOf", 0, 1, g0 - gasleft(), "");
        g0 = gasleft();
        nd.pubkeysOfNode(solo2, 0);
        _row("view", "pubkeysOfNodeIndexed", 0, 1, g0 - gasleft(), "");
    }
}
