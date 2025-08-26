# experiment.py
# Generates tables/CSVs and optional plots for the report.
# Outputs go to ./out/

import argparse
import csv
import os
import random
from statistics import mean
from pathlib import Path

import matplotlib.pyplot as plt  # std plotting; install matplotlib if needed

from schnorr import Params, Keypair, toy_params, gen_key, commit, respond, verify, simulate_transcript, nonce_reuse_recover_x

def ensure_out():
    Path("out").mkdir(parents=True, exist_ok=True)

def write_tex_table_honest(runs: int, passes: int):
    path = "out/table_honest.tex"
    with open(path, "w", encoding="utf-8") as f:
        f.write("\\begin{tabular}{l r}\n\\toprule\nMetric & Value \\\\\n\\midrule\n")
        f.write(f"Runs & {runs} \\\\\n")
        f.write(f"Verifications passed & {passes} \\\\\n")
        f.write(f"Failures & {runs - passes} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")

def write_tex_table_replay(attempts: int, successes: int):
    path = "out/table_replay.tex"
    with open(path, "w", encoding="utf-8") as f:
        f.write("\\begin{tabular}{l r}\n\\toprule\nAttempts & Successes \\\\\n\\midrule\n")
        f.write(f"{attempts} & {successes} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")

def write_tex_table_nonce(true_x: int, recovered_x: int, success: bool):
    path = "out/table_nonce.tex"
    with open(path, "w", encoding="utf-8") as f:
        f.write("\\begin{tabular}{l l c}\n\\toprule\nTrue $x$ & Recovered $x$ & Attack success \\\\\n\\midrule\n")
        mark = "\\checkmark" if success else "$\\times$"
        f.write(f"${true_x}$ & ${recovered_x}$ & {mark} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")

def honest_experiment(P: Params, kp: Keypair, runs: int, seed: int | None) -> int:
    if seed is not None:
        random.seed(seed)
    passes = 0
    for _ in range(runs):
        r, t = commit(P)
        c = random.randrange(P.q)
        s = respond(P, r, c, kp.x)
        passes += int(verify(P, t, c, s, kp.y))
    return passes

def replay_experiment(P: Params, kp: Keypair, attempts: int, seed: int | None) -> int:
    if seed is not None:
        random.seed(seed + 1)
    # Capture a single (t,c,s) transcript
    r, t = commit(P)
    c = random.randrange(P.q)
    s = respond(P, r, c, kp.x)
    successes = 0
    for _ in range(attempts):
        new_c = random.randrange(P.q)
        ok = verify(P, t, new_c, s, kp.y)  # should fail unless new_c == c (rare)
        successes += int(ok and new_c == c)  # count only pathological equality
    return successes

def nonce_reuse_attack(P: Params, kp: Keypair, seed: int | None) -> tuple[int, int, bool]:
    if seed is not None:
        random.seed(seed + 2)
    # Force same r (reuse nonce)
    r, t = commit(P)  # keep r internally
    c1 = random.randrange(P.q)
    c2 = (c1 + 1) % P.q or 2  # ensure different and nonzero
    s1 = respond(P, r, c1, kp.x)
    s2 = respond(P, r, c2, kp.x)
    x_rec = nonce_reuse_recover_x(P, c1, s1, c2, s2)
    return kp.x, x_rec, (x_rec == kp.x)

def plot_dummy(results_honest: int, runs: int):
    # Simple bar plot: passes vs failures
    plt.figure()
    plt.bar(["Pass", "Fail"], [results_honest, runs - results_honest])
    plt.title("Honest Identification Outcomes")
    plt.xlabel("Outcome")
    plt.ylabel("Count")
    plt.tight_layout()
    plt.savefig("out/honest_bar.png", dpi=160)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=50)
    parser.add_argument("--replay", type=int, default=10)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--x", type=int, default=None, help="optional fixed secret x for reproducibility")
    args = parser.parse_args()

    ensure_out()
    P = toy_params()
    kp = gen_key(P, x=args.x)

    # Honest
    passes = honest_experiment(P, kp, args.runs, args.seed)
    write_tex_table_honest(args.runs, passes)

    # Replay (count only trivial accidental equality)
    successes = replay_experiment(P, kp, args.replay, args.seed)
    write_tex_table_replay(args.replay, successes)

    # Nonce reuse
    true_x, x_rec, ok = nonce_reuse_attack(P, kp, args.seed)
    write_tex_table_nonce(true_x, x_rec, ok)

    # Optional quick plot
    try:
        plot_dummy(passes, args.runs)
    except Exception as e:
        print("Plotting skipped:", e)

    # Also dump a CSV summary
    with open("out/summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["metric", "value"])
        w.writerow(["runs", args.runs])
        w.writerow(["passes", passes])
        w.writerow(["replay_attempts", args.replay])
        w.writerow(["replay_successes", successes])
        w.writerow(["true_x", true_x])
        w.writerow(["recovered_x", x_rec])
        w.writerow(["nonce_reuse_success", int(ok)])

    print("Artifacts written to ./out/")

if __name__ == "__main__":
    main()
