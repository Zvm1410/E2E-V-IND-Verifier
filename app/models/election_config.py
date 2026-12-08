from dataclasses import dataclass
from typing import Optional

from app.models.candidate import Candidate


@dataclass(frozen=True)
class ElectionConfig:
    election_id: str
    booth_id: str
    candidates: list[Candidate]
    trustees_n: int
    trustees_t: int
    agents: int
    agent_k: int
    test_rate_num: int
    test_rate_den: int
    ballots_expected: int
    # Simulation mode only (app/services/randomness.py); None in production.
    seed: Optional[int] = None
    mode: str = "production"

    @property
    def simulation(self) -> bool:
        return self.mode == "simulation"

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)
