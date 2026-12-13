# Changelog

Changes to the artefact after the submitted version of the paper.

## Camera-ready

- Proof nonces and encryption randomness now use the operating system's
  CSPRNG outside simulation mode; simulation mode keeps a seeded generator
  for reproducibility.
  - Configurations carry `mode` (`production` by default, or `simulation`).
    In production every secret comes from `secrets`: the dealer's key and
    Shamir coefficients, the encryption randomness `r_i` in `[1, q)`, the
    pre-poll nonces, and the proof nonces and simulated-branch values
    (`app/services/randomness.py`). A seeded generator is refused outside
    simulation mode, and so is a `seed` in a production configuration.
  - `config/election.json` and `config/election_c1.json` are now production
    configurations. Their seeded copies, used by the evaluation, are in
    `config/sim/`.
  - `run_election.py --authority-seed` is refused in production mode: a
    schedule seed the terminal can read is the AOracle case.
  - `harness.bench` uses the CSPRNG by default; `--rng seeded` keeps the old
    draws, and the summary records which was used.
  - SPEC revision 4 records the two modes. No preimage, field or encoding
    changed. Simulation mode draws the same secrets from the same seed as
    before: the trustee setup, ciphertexts and spoil openings are unchanged.
- `harness.figure` writes `results/detection_vs_k.dat`, the data for the
  paper's detection figure, which replaces the fingerprinting table.
- "Matched effort" is now "matched audit volume" in `results/tables.md` and
  the README, as in the paper.
- The full development history, including the verifier freeze commit, is
  public; `INDEPENDENCE.md` and `scripts/check_verifier_unchanged.py` no
  longer refer to an anonymised review copy.
