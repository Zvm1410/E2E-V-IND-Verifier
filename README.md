# E2E-V-IND-Verifier

Cryptographic audit framework for end-to-end verifiable voting on air-gapped
electronic voting machines, with an independently written verifier and the
evaluation reported in the paper.

A vote is a vector of exponential-ElGamal ciphertexts over the 3072-bit RFC
3526 group, one per candidate, each with a Cramer-Damgard-Schoenmakers proof
that it encrypts 0 or 1 and a Chaum-Pedersen proof that the vector sums to
one. The machine commits to every ballot's randomness before the poll opens,
and an off-machine testing authority commits to a test schedule; scheduled
ballots are challenged and opened, which is what catches a machine that
redirects votes. Trustees decrypt only the per-candidate aggregates, with
proofs. Everything is published on a signed bulletin board that the verifier
checks property by property.

The artefact is archived at Zenodo,
[doi:10.5281/zenodo.25163345](https://doi.org/10.5281/zenodo.25163345).

The normative description is [`spec/SPEC.md`](spec/SPEC.md) (version `v1`,
revision 4). Changes to the artefact are listed in
[`CHANGELOG.md`](CHANGELOG.md).

## Layout

| Path | Contents |
|---|---|
| `spec/` | The specification and its test vectors |
| `app/` | Voting machine: kiosk GUI, configuration loader, ballot service, attack hooks, fingerprinting adversaries |
| `crypto/` | Group, encoding, exponential ElGamal, validity and sum-to-one proofs, `encrypt_and_prove`, base hash |
| `tally/` | Trusted dealer, Shamir sharing, threshold decryption, decryption proofs |
| `board/` | Bulletin board, digest, Ed25519 multisignature, export checks |
| `testing_authority.py` | Off-machine holder of the test-schedule seed (SPEC 10.2) |
| `run_election.py` | One election end to end, with the attack hooks as flags |
| `export_bundle.py`, `make_bundles.sh` | Package one election; build every evaluation scenario |
| `verifier/` | Independent verifier: properties P1 to P5, with attribution |
| `baseline/` | C0: detection probability of post-election paper audits |
| `harness/` | Evaluation: simulated elections, sweep, full-crypto runs, tables, hardware benchmark |
| `config/` | Production configurations; seeded simulation copies in `config/sim/` |
| `results/` | Evaluation output, `tables.md`, and `detection_vs_k.dat` for the paper's detection figure |
| `tests/` | Verifier and harness tests; boards in `tests/fixtures/` |
| `scripts/` | Sanity scripts for the attack hooks; the verifier independence check |
| `docs/pi-benchmark.md` | How to run the hardware benchmark |

## Verifier independence

`verifier/` never imports from, and was not written from, `crypto/` or
`tally/`. It was built from the specification, the test vectors and exported
boards, and completed before the prover's cryptography entered this
repository. [`INDEPENDENCE.md`](INDEPENDENCE.md) gives the commit and file
hashes; `python scripts/check_verifier_unchanged.py` shows the verifier's
logic has not changed since, and `tests/test_independence.py` enforces the
import rule on every test run.

## Setup

```
python3 -m venv .venv           # Python 3.11 or later
source .venv/bin/activate
pip install -r requirements.txt
```

## Production and simulation modes

A configuration's `mode` is `production` (the default) or `simulation`
(SPEC 5.1). In production mode every secret, including the encryption
randomness, the proof nonces and the dealer's key, comes from the operating
system's CSPRNG, a `seed` in the configuration is an error, and
`run_election.py --authority-seed` is refused, because a schedule seed the
terminal can read is the AOracle case. Simulation mode requires a `seed` and
draws everything from it, so a run can be reproduced exactly; the evaluation
uses the simulation copies in `config/sim/`.

## Run an election and verify it

```
python run_election.py --ballots 40 --out-dir out
python -m verifier out/board.json out/signatures.json --tester out/tester_selections.json
```

`run_election.py` takes `--redirect-to N` (vote redirection), `--stuff N`
(ballot stuffing), `--malform` (malformed ballot), `--tamper-tally` (tally
manipulation), `--retroactive-edit` (board edited after signing), and
`--config config/election_c1.json` for configuration C1 (no test ballots).
Add `--config config/sim/election.json` (or `config/sim/election_c1.json`) for
a reproducible simulation-mode run.
The verifier prints `Accept`, or `Reject` with the failing property and
record, and the state of each of P1 to P5: passed, failed, not exercised or
not checked.

`bash make_bundles.sh` builds all seven scenarios: a clean election, one per
attack, and C1, from the simulation configurations so that the bundles are
reproducible.

## Evaluation

```
python -m harness.sweep                                   # 234 cells x 2000 simulated elections
python -m harness.full_runs --clean 12 --redirect 12      # false rejection and the fast-model check, real crypto
python -m harness.full_runs --attribution .               # attribution on the seven bundles
python -m harness.tables                                  # results/tables.md
python -m harness.figure                                  # results/detection_vs_k.dat, the paper's detection figure
python -m harness.bench --ballots 500 --m 2,4,6,8,16      # hardware benchmark (docs/pi-benchmark.md)
```

The full-crypto runs take about 45 minutes on four cores; the paper's
figures are from 12 clean and 12 redirection runs. `results/tables.md` numbers
its tables for itself and gives the paper's number for each.

`harness/sim.py` describes what the fast election model simulates, and why
the full-crypto runs are the check on it. The full-crypto runs check the
blind adversary only; A1 to A3 are evaluated in the fast model alone.

`harness.bench` draws the encryption randomness and proof nonces from the
CSPRNG by default, as production does; `--rng seeded` reproduces the seeded
draws, and the summary JSON records which was used. The paper's Table 7 is
from the Raspberry Pi 5 runs in `results/bench_raspberrypi_*`, made on 2 and 3
October 2026 with an earlier version of `harness.bench` that used the seeded
draws and named its files by hostname (see `docs/pi-benchmark.md`).

The tester profiles are synthetic, chosen to stress the indistinguishability
assumption, not measured: voters arrive with exponential gaps of mean 90 s,
take a log-normal time from selection to confirmation (median 1.8 s,
log-scale sigma 0.5) and use the keypad 3% of the time; a disciplined tester
is drawn from the same distributions; a naive tester has median 4.5 s
(sigma 0.4) and uses the keypad 80% of the time. A1 treats the first five
ballots and the first two minutes as tests; A2 treats a
selection-to-confirmation time above 2.5 s as a test.

| Configuration | Detection mechanism |
|---|---|
| C0 | Post-election paper audit: cluster sampling of polling stations, or simple random sampling at the same rate |
| C1 | Full cryptographic pipeline and verifier, no test ballots |
| C2 | C1 plus scheduled test ballots at rate p |

| Adversary | Decides which ballots to manipulate from |
|---|---|
| A0 | Nothing (blind) |
| A1 | Elapsed time and ballot position |
| A2 | Selection-to-confirmation time and input device |
| A3 | A leaked copy of the schedule, partly correct |
| AOracle | The true schedule (calibration) |

## What the guarantees assume

- **Cast-as-intended (P3) is verifiable given an honest, disciplined
  tester.** A machine that redirects a vote and then opens the challenged
  ballot truthfully leaves a consistent board; only the tester's own record
  of what they pressed shows the mismatch (SPEC 11.1). That record is held by
  the tester, not published, so the public verifier on its own checks P3's
  board-level conditions only, and reports P3 as passed if they hold. Pass the
  record with `--tester` for the full check. A compromised tester is outside
  the threat model, and a tester whose behaviour differs from voters' lets a
  fingerprinting machine avoid most challenges (`results/tables.md`, Table 2).
- **P1, P2, P4 and P5 need no trusted party:** anyone with the board and the
  signature file can check them.
- **Detection figures** are for a blind adversary unless the table says
  otherwise, and compare mechanisms at matched audit volume (units handled),
  not matched labour (`results/tables.md`, Table 4). The C0 figures assume
  every audited slip is intact and read correctly, so they are an upper bound
  on the paper audit.

## Tests

```
pytest -n 4                        # 281 unit and integration tests, about 9 minutes on 4 cores
pytest -m "slow or not slow" -n 4  # all 290, including the seven 60-ballot boards end to end
```

## Licence

MIT; see [`LICENSE`](LICENSE).
