# LeanPcs8288Verifier accepts honest proofs for every depsHash: the baseline checks a vacuous statement, and PqPrivacyPool8288 can be drained

Track `pq-evm-blueprints`, Grand Challenge 1 / 3 (`W3B.MaliciousBuilder8288Sound`). Baseline: `MuncleUscles/pq-evm-blueprints@228432a` (`main`), `baselines/evm-leanpcs-verifier/contracts/{LeanPcs8288Verifier,PqPrivacyPool8288}.sol`, published runtime `artifacts/leanpcs-8288-128bit.evm-artifact.v1.json` (9,520 B). PoC: https://github.com/DikaCream/pq-evm-blueprints/tree/bba25819a006326cb01c35dcbcf34ae6a5303a2e (branch `whir-forgery-poc`).

This is defensive research on the track's own reference baseline. The contract is not deployed in production.

## Result

**Claim.** For every `depsHash != 0`, every `claimCount >= 1` and every `profileId` in {0, 1, 2}, there is a WHIR proof that `verify8288BatchProfile` accepts. The proof is computable in seconds. So an accepted proof says nothing about `depsHash` or its claims. The 128.22-bit (MCA-128) and 128.61-bit (Johnson-128) figures bound a relation that every statement satisfies.

**Executable evidence (all on the exact published runtime bytecode).** `forge.py` is an honest prover for this verifier's bespoke transcript (260 lines of Python, numpy and pycryptodome). It forged proofs for the published vector `depsHash = 0xc3c3...82eb`:

| profile | proof bytes | prover time | frame gas | tamper control (1 byte flipped) |
| --- | ---: | ---: | ---: | --- |
| M1-Toy (0) | 5,566 | 0.9 s | 727,651 | rejected |
| MCA-128 (1) | 53,426 | 40.6 s | 6,757,327 | rejected |
| Johnson-128 (2) | 87,026 | 57.8 s | 11,022,111 | rejected |

Proof sizes and gas match the published honest vectors (MCA 52,978-53,650 B, Johnson 85,458-87,186 B), so these are ordinary proofs, not malformed edge cases. Prover time is dominated by the three 22-bit PoW grinds and the round-0 Merkle tree.

**Exploit.** `Drain.t.sol`: a victim deposits 10 ETH. An attacker contract builds its own `DepClaim96` with `encodeSpendDepClaim96` (the current root, fresh nullifiers, `feeValue = 10 ETH`) and forges a proof for `keccak256(claim96)`. In one transaction it calls `verify8288BatchProfile(..., 1, proof)` and then `spend2In2Out(..., useDirectWitness = true, "", "")`. Final state: attacker +10 ETH, pool 0. With the MCA-128 proof the test uses 12.19M gas. With the toy proof it uses 5.73M gas.

## Why: the accepted relation has no witness constraint

Reading the verifier (line numbers refer to `LeanPcs8288Verifier.sol@228432a`):

1. `depsHash` and `claimCount` enter only as hash inputs. They seed two public values, `yPub0 = sampleFp5(keccak("8288-pub0" || depsHash || count))` and `yPub1` (from `"8288-pub1"`) (L543-550), and the transcript seed (L552-556).
2. The committed root `root_0` is read from the proof (L564-566). There is no verification key, preprocessed commitment, or constraint/AIR check. `privacyCircuitVkHash` never reaches the verifier.
3. The initial claim is `yPub0 + gPub*yPub1 + gamma0*yOod0` (L588-591). The final weight is `W_total = eq(0,a) + gPub*eq(e0,a) + sum_j gamma_j * K(z_j; a)` (L808-840), where `K(z; a) = prod_i ((1 - a_i) + a_i z^(2^i))` is the multilinear extension of `b -> z^int(b)`. So the sumcheck proves `sum_b f(b) w(b)` for `w = eq(0,.) + gPub eq(e0,.) + OOD/shift terms`. The constraints on the committed table `f` are exactly `f(0..0) = yPub0` and `f(1,0..0) = yPub1`, plus WHIR proximity.

So the accepted relation is R = { (depsHash, count) : there is a table f with f(0) = yPub0 and f(e0) = yPub1 whose RS codeword is committed under a root the prover picks }. Every statement is in R. The witness `f = yPub0*eq(0,.) + yPub1*eq(e0,.)` has codeword `g(x) = yPub0 + yPub1*x`. That polynomial has degree 1, so it is a valid Reed-Solomon codeword at every rate in every profile, and the honest WHIR prover succeeds with probability 1. After the first fold every later function is constant, which is why the prover is cheap. No step uses a WHIR soundness error, grinding, or Fiat-Shamir weakness.

## Second, independent issue: profile downgrade

`verify8288BatchProfile` is public and accepts `profileId = 0` (M1-Toy: `mu0 = 12`, queries `[4,3,2]`, `powBits = 16`, 21.81 MCA bits) (L113-121, L511-519). It caches `depsHash` in transient slot `0x8288` exactly as for the 128-bit profiles. `PqPrivacyPool8288.spend2In2Out` reads `verifiedDepsHash` / `isClaimApproved` but never `verifiedProfileId` (pool L163-177). So even after the statement is bound to real claims, pool soundness is capped by the 21.81-bit toy profile unless consumers check the profile or the toy entry is removed. The toy drain variant demonstrates this path.

## Consequences for the track

- **`W3B.MaliciousBuilder8288Sound` is false for the pinned contract.** A malicious builder who chooses `DEPS_HASH` gets acceptance for any claim set, and the pool pays out. Proving that node requires changing the verifier first.
- **Gas-ladder baseline.** The 6,644,467-gas (MCA) and 10,759,524-gas (Johnson) baselines measure a standalone PCS-opening check. They do not measure a batch-claim verifier. A sound design must also tie the claims (`depsHash`, `vkHash`) to the committed polynomial, for example through a fixed preprocessed or verification-key commitment and a constraint/AIR check whose public inputs include `depsHash`. That cost is absent from every rung comparison so far. Rung claims (Rung 1, PR #26/#36) should state that they inherit this scope.
- **Reusable tooling.** pr-36 records that "no WHIR prover is built for this verifier's bespoke transcript". `forge.py` is such a prover. It is honest for arbitrary product-form tables, so future profiles can be measured on real proofs instead of analytic estimates (it needs the table generalized beyond one non-trivial factor per term for dense witnesses).

## Suggested fixes (minimum)

1. Bind the statement: verify a relation that depends on a fixed verification key, with `depsHash`, `claimCount` and the circuit `vkHash` as public inputs constrained by the proof (not only absorbed into the transcript). Reject any proof whose `root_0` is not derived from or checked against that key.
2. Remove `PROFILE_M1_TOY` from the public entrypoint, or have every consumer (pool, `isClaimApproved`) require `verifiedProfileId() >= 1`.
3. Add regression tests that the PoC proofs (`poc/proofs/*.hex`) are rejected.

## Reproduce

```sh
git clone -b whir-forgery-poc https://github.com/DikaCream/pq-evm-blueprints poc-repo && cd poc-repo
pip install numpy pycryptodome; cd poc && forge test -vv      # 4/4 pass (Foundry >= 1.9, solc 0.8.37 via-ir, runs 3000, osaka)
PID=0 PROOF=proofs/drain-toy.hex forge test --match-test testDrain -vv
python3 ../forge.py 0xc3c39cad1f05c507b0c16081e445f4e94f88fa8c01d604045c071fd118df82eb 1 1 /tmp/mca.hex   # byte-identical to proofs/mca.hex
```

SHA-256 prefixes: `forge.py` eae916da879a630a; `poc/src/LeanPcs8288Verifier.sol` 7f16f6a2ab3fdbfc and `PqPrivacyPool8288.sol` d81eaa93e4f7a72d (both identical to baseline `main@228432a`); `proofs/artifact-runtime.hex` 0ccea0cb5b22e2a2; `proofs/mca.hex` d606ec9bda41170b; `proofs/johnson.hex` 6ddc53cc2bd3b843; `proofs/toy.hex` 0029ac6a4184682e; `proofs/drain-mca.hex` 3928c62e100efd52; `proofs/drain-toy.hex` d4e654822e935f8c.

## Limits

Non-formal: the claim is argued from the source and demonstrated by execution on revm (Foundry 1.9.0, Osaka). It is not proved in Lean. It concerns only the pinned baseline contracts. It does not dispute the WHIR error bounds in pr-15, pr-16 and pr-37, which remain correct for the proximity statements they bound. The gas cost of a statement-bound verifier is not measured here. `wallet.yul` is not affected, because Mode 0x03 trusts a system-fed `tstore(0x8288)`, not this verifier.
