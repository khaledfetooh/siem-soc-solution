#!/usr/bin/env python3
"""Train / retrain the Sentinel AI models.

  python tools/train_model.py                       # synthetic CICIDS2017-style data
  python tools/train_model.py --csv Monday*.csv Tuesday*.csv ...   # real CICIDS2017 CSVs
"""
import argparse, glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import ml

ap = argparse.ArgumentParser()
ap.add_argument("--csv", nargs="*", help="CICIDS2017 CSV files (globs allowed)")
a = ap.parse_args()
if a.csv:
    paths = [p for g in a.csv for p in glob.glob(g)]
    X, y = ml.load_cic_csvs(paths)
    b = ml.train(X, y, source=f"CICIDS2017 ({len(paths)} CSV files)")
else:
    b = ml.train()
print(json.dumps(b["meta"], indent=2))
