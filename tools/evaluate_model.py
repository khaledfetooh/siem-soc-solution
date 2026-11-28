#!/usr/bin/env python3
"""Honest evaluation of the Sentinel Random Forest on real CICIDS2017 CSV files.

Why this exists: the 99.95% accuracy in the README comes from a RANDOM split. Flows from the same
attack session land on both sides of that split, so the number is optimistic. This script compares:

  1. random split           (what the README quotes; optimistic)
  2. time-block split       (per file: first 70% of rows to train, last 30% to test; no shuffling,
                             so test flows come from a LATER part of the capture than the training flows)

and prints precision / recall / F1 per class plus the confusion matrix.

  python tools/evaluate_model.py --csv Monday*.csv Tuesday*.csv Friday*PortScan*.csv Friday*DDos*.csv
  python tools/evaluate_model.py --csv *.csv --out docs/evaluation_results.json

The CSVs are not in the repo (about 700 MB). Mirror: https://huggingface.co/datasets/c01dsnap/CIC-IDS2017
"""
import argparse
import glob
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import ml  # noqa: E402


def load_ordered(paths, max_rows_per_file=400000):
    """Load files keeping row order. Rows are thinned with a fixed stride (not shuffled) to bound memory."""
    import pandas as pd
    cols = list(ml.CIC_COLUMNS) + ["Label"]
    out = []
    for p in paths:
        df = pd.read_csv(p, skipinitialspace=True, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        df = df[cols].replace([np.inf, -np.inf], np.nan).dropna()
        if len(df) > max_rows_per_file:
            step = int(np.ceil(len(df) / max_rows_per_file))
            df = df.iloc[::step]
        df = df.copy()
        df["cls"] = df["Label"].map(ml.map_cic_label)
        X = df[list(ml.CIC_COLUMNS)].rename(columns=ml.CIC_COLUMNS)[ml.FEATURES].to_numpy(dtype=float)
        X[:, ml.FEATURES.index("duration")] /= 1000.0  # same unit conversion as training
        out.append((os.path.basename(p), X, df["cls"].to_numpy()))
    return out


def fit_and_report(Xtr, ytr, Xte, yte, name):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report, confusion_matrix
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler().fit(np.log1p(np.abs(Xtr)))
    tf = lambda A: scaler.transform(np.log1p(np.abs(A)))
    clf = RandomForestClassifier(n_estimators=120, max_depth=18, n_jobs=-1, random_state=1,
                                 min_samples_leaf=2, class_weight="balanced").fit(tf(Xtr), ytr)
    pred = clf.predict(tf(Xte))
    labels = sorted(set(yte) | set(pred))
    rep = classification_report(yte, pred, labels=labels, output_dict=True, zero_division=0)
    cm = confusion_matrix(yte, pred, labels=labels)
    return {"name": name, "train_rows": int(len(Xtr)), "test_rows": int(len(Xte)),
            "accuracy": round(float((pred == yte).mean()), 4), "labels": labels,
            "per_class": {k: {"precision": round(rep[k]["precision"], 4), "recall": round(rep[k]["recall"], 4),
                              "f1": round(rep[k]["f1-score"], 4), "support": int(rep[k]["support"])} for k in labels},
            "confusion_matrix": cm.tolist()}


def show(r):
    print(f"\n=== {r['name']} === train={r['train_rows']} test={r['test_rows']} accuracy={r['accuracy']}")
    print(f"{'class':<14}{'precision':>10}{'recall':>9}{'f1':>8}{'support':>10}")
    for k, v in r["per_class"].items():
        print(f"{k:<14}{v['precision']:>10}{v['recall']:>9}{v['f1']:>8}{v['support']:>10}")
    print("confusion matrix (rows = true, cols = predicted):", r["labels"])
    for lab, row in zip(r["labels"], r["confusion_matrix"]):
        print(f"  {lab:<14}", row)


def main():
    from sklearn.model_selection import train_test_split
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", nargs="+", required=True)
    ap.add_argument("--test-csv", nargs="*", help="optional: CSVs from OTHER days used only for testing (cross-day check)")
    ap.add_argument("--out", help="write results as JSON")
    ap.add_argument("--train-frac", type=float, default=0.7)
    ap.add_argument("--max-rows", type=int, default=400000, help="max rows kept per CSV (fixed-stride thinning, keeps time order)")
    a = ap.parse_args()
    paths = sorted({p for g in a.csv for p in glob.glob(g)})
    if not paths:
        sys.exit("No CSV files found.")
    files = load_ordered(paths, a.max_rows)

    # 1) random split (optimistic)
    X = np.vstack([f[1] for f in files]); y = np.concatenate([f[2] for f in files])
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    rand = fit_and_report(Xtr, ytr, Xte, yte, "random split (optimistic)")

    # 2) time-block split per file
    trX, trY, teX, teY = [], [], [], []
    for _, Xf, yf in files:
        cut = int(len(Xf) * a.train_frac)
        trX.append(Xf[:cut]); trY.append(yf[:cut]); teX.append(Xf[cut:]); teY.append(yf[cut:])
    block = fit_and_report(np.vstack(trX), np.concatenate(trY), np.vstack(teX), np.concatenate(teY),
                           f"time-block split ({int(a.train_frac*100)}% earlier rows train / later rows test)")
    results = [rand, block]
    cross = None
    if a.test_csv:
        # 3) cross-day: train on everything above, test on files from other days (never seen in training)
        tpaths = sorted({p for g in a.test_csv for p in glob.glob(g)})
        tfiles = load_ordered(tpaths, a.max_rows)
        Xt = np.vstack([f[1] for f in tfiles]); yt = np.concatenate([f[2] for f in tfiles])
        cross = fit_and_report(X, y, Xt, yt, "cross-day (train on the files above, test on other days: " + ", ".join(f[0].split(".")[0] for f in tfiles) + ")")
        results.append(cross)
    for r in results:
        show(r)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"files": [f[0] for f in files], "random_split": rand, "time_block_split": block, "cross_day": cross}, fh, indent=2)
        print("\nwrote", a.out)


if __name__ == "__main__":
    main()
