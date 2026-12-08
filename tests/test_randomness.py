"""Secret randomness: the OS CSPRNG in production, a seeded generator only in
simulation mode (app/services/randomness.py)."""

import json
import pathlib
import secrets
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import crypto  # noqa: E402,F401  (sys.path side effect)

from app.services.ballot_service import BallotService  # noqa: E402
from app.services.election_loader import ElectionConfigError, load_election_config  # noqa: E402
from app.services.poll_state import PollState  # noqa: E402
from app.services.randomness import SeededRandomnessRefused, secret_rng, seeded  # noqa: E402
from tally.trustees import run_dealer  # noqa: E402

PRODUCTION = ROOT / "config" / "election.json"
SIMULATION = ROOT / "config" / "sim" / "election.json"


def _write(tmp_path, **changes):
    data = json.loads(PRODUCTION.read_text())
    data.update(changes)
    path = tmp_path / "election.json"
    path.write_text(json.dumps(data))
    return path


def test_shipped_configurations():
    prod = load_election_config(PRODUCTION)
    assert not prod.simulation and prod.seed is None
    sim = load_election_config(SIMULATION)
    assert sim.simulation and isinstance(sim.seed, int)
    assert load_election_config(ROOT / "config" / "election_c1.json").seed is None
    assert load_election_config(ROOT / "config" / "sim" / "election_c1.json").simulation


def test_seed_refused_outside_simulation_mode(tmp_path):
    with pytest.raises(ElectionConfigError, match="simulation"):
        load_election_config(_write(tmp_path, seed=1))
    with pytest.raises(ElectionConfigError, match="simulation"):
        load_election_config(_write(tmp_path, seed=1, mode="production"))


def test_simulation_mode_needs_a_seed(tmp_path):
    with pytest.raises(ElectionConfigError, match="seed"):
        load_election_config(_write(tmp_path, mode="simulation"))


def test_unknown_mode_refused(tmp_path):
    with pytest.raises(ElectionConfigError, match="mode"):
        load_election_config(_write(tmp_path, mode="test"))


def test_production_rng_is_the_os_csprng():
    prod = load_election_config(PRODUCTION)
    assert isinstance(secret_rng(prod, lambda s: s), secrets.SystemRandom)
    with pytest.raises(SeededRandomnessRefused):
        seeded(prod, 1)


def test_simulation_rng_is_reproducible():
    sim = load_election_config(SIMULATION)
    a = secret_rng(sim, lambda s: s ^ 7)
    b = secret_rng(sim, lambda s: s ^ 7)
    assert a.getrandbits(256) == b.getrandbits(256)


def test_production_dealer_is_fresh():
    assert run_dealer(5, 3).pk != run_dealer(5, 3).pk
    assert run_dealer(5, 3, seed=11).pk == run_dealer(5, 3, seed=11).pk


def test_production_ballot_secrets_are_fresh():
    """Two production terminals with the same configuration share no secret;
    two simulation terminals with the same seed share all of them."""
    prod = load_election_config(PRODUCTION)
    a, b = BallotService(prod, PollState()), BallotService(prod, PollState())
    assert a._r_int[1] != b._r_int[1]
    assert a.pre_poll_nonces[1] != b.pre_poll_nonces[1]
    assert a.trustee_setup.pk != b.trustee_setup.pk

    sim = load_election_config(SIMULATION)
    c, d = BallotService(sim, PollState()), BallotService(sim, PollState())
    assert c._r_int[1] == d._r_int[1]
    assert c.trustee_setup.pk == d.trustee_setup.pk


def test_authority_seed_refused_in_production(tmp_path):
    out = subprocess.run(
        [sys.executable, "run_election.py", "--config", str(PRODUCTION), "--ballots", "1",
         "--out-dir", str(tmp_path), "--authority-seed", "1"],
        cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 2
    assert "simulation" in out.stderr
