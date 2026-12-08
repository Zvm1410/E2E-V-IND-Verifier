"""Data for the detection plot that replaces the fingerprinting table in the
paper: detection probability under C2 against k, one series per adversary,
at the headline rate p = 1/20.

    python -m harness.figure          # writes results/detection_vs_k.dat

The .dat file is a whitespace-separated table that pgfplots reads directly
(the paper draws the figure from it). The full table with Wilson intervals
stays in results/tables.md (Table 2).

A1 is one series: its naive- and disciplined-tester cells are pooled
(4,000 elections per point), because the two regimes differ by at most
about 0.02 (at k = 10). The script prints that largest difference so the
caption can quote it.
"""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
P = "1/20"

# column name -> list of (adversary, tester, leak) cells pooled into it
SERIES = {
    "A0": [("A0", "-", "0.0")],
    "AOracle": [("AOracle", "-", "0.0")],
    "A1": [("A1", "disciplined", "0.0"), ("A1", "naive", "0.0")],
    "A2disc": [("A2", "disciplined", "0.0")],
    "A2naive": [("A2", "naive", "0.0")],
    "A3q25": [("A3", "-", "0.25")],
    "A3q50": [("A3", "-", "0.5")],
    "A3q75": [("A3", "-", "0.75")],
}


def load(results):
    with open(results / "sweep.csv") as f:
        return [r for r in csv.DictReader(f) if r["config"] == "C2" and r["p"] == P]


def build(rows):
    index = {(r["adversary"], r["tester"], r["leak"], int(r["k"])): r for r in rows}
    ks = sorted({int(r["k"]) for r in rows})
    table = []
    for k in ks:
        line = {"k": k}
        for name, cells in SERIES.items():
            hits = sum(int(index[c + (k,)]["detected"]) for c in cells)
            runs = sum(int(index[c + (k,)]["runs"]) for c in cells)
            line[name] = hits / runs
        table.append(line)
    a1_gap = max(abs(float(index[("A1", "disciplined", "0.0", k)]["rate"])
                     - float(index[("A1", "naive", "0.0", k)]["rate"])) for k in ks)
    a1_gap_k = max(ks, key=lambda k: abs(float(index[("A1", "disciplined", "0.0", k)]["rate"])
                                         - float(index[("A1", "naive", "0.0", k)]["rate"])))
    return table, a1_gap, a1_gap_k


def main():
    results = ROOT / "results"
    table, gap, gap_k = build(load(results))
    cols = ["k"] + list(SERIES)
    lines = [" ".join(cols)]
    lines += [" ".join(str(row["k"]) if c == "k" else f"{row[c]:.4f}" for c in cols)
              for row in table]
    out = results / "detection_vs_k.dat"
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {out}")
    print(f"A1 naive vs disciplined: largest difference {gap:.3f} at k = {gap_k}")


if __name__ == "__main__":
    main()
