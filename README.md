# Zero-Knowledge Auth (Schnorr) – Class Report

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install matplotlib
make all
```


## Run script
```bash
python experiment.py --runs 50 --replay 10 --seed 1337
```

# --runs 100

- Runs 100 honest identification sessions.

- Each session:

    - Prover picks random nonce r and commits with t.

    - Verifier sends challenge c.

    - Prover responds with s.

    - Verifier checks the equation.

**Purpose**: shows that the protocol always succeeds when both sides are honest.

# --replay 20

- Runs 20 replay attack attempts.

- Replay attack = an attacker records a valid transcript (t, c, s) and tries to reuse it with a new challenge.

- Since each challenge is fresh, these attempts should fail.

- The output will show attempts vs. successes (expect near zero).

# --seed 2025

- Sets the random seed for reproducibility.

- Ensures the same nonces r and challenges c are picked each run.

- Running with the same seed → identical results every time.

Without this flag, results vary from run to run.