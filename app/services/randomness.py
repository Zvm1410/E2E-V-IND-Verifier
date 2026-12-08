"""Where the machine's secret randomness comes from.

Every secret value the election draws -- the dealer's key and Shamir
coefficients, the pre-committed encryption randomness r_i, the commitment
nonces, the proof nonces and the trustees' decryption-proof nonces --
comes from one of two sources:

* production mode (the default): the operating system's CSPRNG, through
  ``secrets``. Nothing is derived from the configuration, so nothing the
  terminal can read determines a secret.
* simulation mode (``"mode": "simulation"`` in the configuration, with a
  ``seed``): a seeded ``random.Random``, so an evaluation run can be
  replayed bit for bit. Mersenne Twister is not a cryptographic generator,
  and anyone who knows the seed can recompute every secret of the run, so
  a seed is refused outside simulation mode (``election_loader``) and
  ``seeded`` below refuses to hand out a seeded generator to a production
  configuration.

``crypto`` and ``tally`` take an ``rng`` object with ``randrange``;
``secrets.SystemRandom`` provides it from the OS CSPRNG.
"""

from __future__ import annotations

import random
import secrets
from typing import Callable, Union

Rng = Union[random.Random, secrets.SystemRandom]


class SeededRandomnessRefused(RuntimeError):
    """A seeded generator was requested outside simulation mode."""


def secret_rng(config, derive: Callable[[int], int]) -> Rng:
    """The generator for one family of secret values.

    In simulation mode, ``random.Random(derive(config.seed))``; ``derive``
    keeps each family's seed distinct, as the earlier code did, so a
    simulated run reproduces the boards it produced before. In production
    mode, the OS CSPRNG, and ``derive`` is never called.
    """
    if getattr(config, "simulation", False):
        return seeded(config, derive(int(config.seed)))
    return secrets.SystemRandom()


def seeded(config, seed: int) -> random.Random:
    """A seeded generator, only for a simulation-mode configuration."""
    if not getattr(config, "simulation", False):
        raise SeededRandomnessRefused(
            "a seeded generator is available in simulation mode only; a production "
            "election draws every secret value from the operating system's CSPRNG"
        )
    return random.Random(seed)


def dealer_seed(config):
    """The dealer's seed: the configuration seed in simulation mode, else None
    (tally.trustees.run_dealer then draws from the OS CSPRNG)."""
    return int(config.seed) if getattr(config, "simulation", False) else None


def nonce_bytes(rng: Rng, n: int) -> bytes:
    """n random bytes from ``rng``: secrets.token_bytes for the CSPRNG."""
    if isinstance(rng, secrets.SystemRandom):
        return secrets.token_bytes(n)
    return rng.randbytes(n)
