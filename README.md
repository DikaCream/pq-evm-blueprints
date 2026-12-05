# LeanPcs8288Verifier: accepted proofs for any depsHash (proof of concept)

Supporting data for the research note `research/notes/leanpcs-8288-statement-forgery.md`
(track `pq-evm-blueprints`). This is defensive research on the track's own reference baseline.
The baseline is not a deployed production contract.

Baseline: `MuncleUscles/pq-evm-blueprints@228432a314d98b8da7e27be35ec46505bfd7c094` (main),
`baselines/evm-leanpcs-verifier/`. `poc/src/*.sol` are byte-identical copies of the baseline sources
(SHA-256 `7f16f6a2ab3fdbfc...` and `d81eaa93e4f7a72d...`). `poc/proofs/artifact-runtime.hex` is the
`runtimeHex` of `artifacts/leanpcs-8288-128bit.evm-artifact.v1.json` (9,520 bytes).

## What is here

- `forge.py`: an honest WHIR prover for the verifier's transcript. It needs about 400 lines of Python
  and depends only on numpy and pycryptodome. For any `(depsHash, claimCount, profileId)` it commits to
  the 2-entry table `f = yPub0*eq(0,.) + yPub1*eq(e0,.)` and outputs an accepted proof.
  Toy: 0.5-0.9 s. MCA-128: 41-54 s. Johnson-128: 58 s. Almost all of the time is the 22-bit PoW and
  the round-0 Merkle tree.
- `poc/test/Artifact.t.sol`: the forged proofs for the published vector depsHash
  `0xc3c3...82eb` (claimCount 1) are accepted by the exact published runtime bytecode under all three
  profiles. Frame gas: toy 727,651; MCA-128 6,757,327; Johnson-128 11,022,111. Flipping one proof
  byte makes the verifier reject, which is the control.
- `poc/test/Drain.t.sol`: the full exploit. A victim deposits 10 ETH into `PqPrivacyPool8288`. In one
  transaction an attacker contract approves its own `DepClaim96` (fresh nullifiers,
  `feeValue = 10 ETH`) by calling `verify8288BatchProfile` with a forged proof, and then calls
  `spend2In2Out`. Result: attacker +10 ETH, pool balance 0. Shown for MCA-128 (default) and for the
  toy profile.

## Reproduce

```sh
pip install numpy pycryptodome   # Foundry >= 1.9 with solc 0.8.37 (auto-installed by forge)
cd poc && forge test -vv          # 4 tests pass (drain with MCA-128, three profiles on published bytecode)
PID=0 PROOF=proofs/drain-toy.hex forge test --match-test testDrain -vv   # drain via the 21.81-bit profile
# regenerate any proof (the depsHash printed by testDrain is 0xd991d30f...809d):
python3 forge.py 0xd991d30f2f47f66eb944f643224d64895a2928ee7a0dd20fd54ea50834f1809d 1 1 poc/proofs/drain-mca.hex
python3 forge.py 0xc3c39cad1f05c507b0c16081e445f4e94f88fa8c01d604045c071fd118df82eb 1 2 poc/proofs/johnson.hex
```

The prover is deterministic, so the regenerated files are byte-identical (check with `sha256sum`).
