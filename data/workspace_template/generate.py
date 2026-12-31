"""Build a small sample report for checking layouts."""

import random

from tools import format_table

SEED = 4207


def sample_rows(n=5):
    rng = random.Random(SEED)
    return [(f"Team {i + 1}", rng.randint(3, 40)) for i in range(n)]


if __name__ == "__main__":
    print(format_table(("Team", "Headcount"), sample_rows()))
