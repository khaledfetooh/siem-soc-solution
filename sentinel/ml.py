"""
AI attack detection.

Two models work together on network *flows*:
  * IsolationForest  - unsupervised anomaly detector, trained on benign flows only.
  * RandomForest     - supervised classifier (benign / port_scan / ddos / syn_flood / brute_force / other_attack).

Feature set mirrors CICIDS2017 CSV columns, so the same model can be trained on the real dataset:
  python tools/train_model.py --csv path/to/CICIDS2017/*.csv
Without the dataset, the models are trained on synthetic flows generated to match typical CICIDS2017
distributions (see synthetic_dataset). The accuracy shown in the UI is on a held-out split of
whatever data was used (stored in the model metadata as `source`).
"""
import json
import os
import threading
import time
from collections import defaultdict

import numpy as np

try:
    import joblib
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler
    SKLEARN_OK = True
except ImportError:  # pragma: no cover
    SKLEARN_OK = False

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")
MODEL_PATH = os.path.join(MODEL_DIR, "sentinel_model.joblib")

FEATURES = [
    "dst_port", "duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "pkt_len_mean", "pkt_len_std", "syn_count", "ack_count", "rst_count",
    "pkts_per_s", "bytes_per_s",
]
# CICIDS2017 column names -> our features
CIC_COLUMNS = {
    "Destination Port": "dst_port", "Flow Duration": "duration",
    "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "Packet Length Mean": "pkt_len_mean", "Packet Length Std": "pkt_len_std",
    "SYN Flag Count": "syn_count", "ACK Flag Count": "ack_count", "RST Flag Count": "rst_count",
    "Flow Packets/s": "pkts_per_s", "Flow Bytes/s": "bytes_per_s",
}
CLASSES = ["benign", "port_scan", "ddos", "syn_flood", "brute_force", "other_attack"]


def map_cic_label(label):
    l = str(label).strip().lower()
    if l == "benign":
        return "benign"
    if "portscan" in l:
        return "port_scan"
    if "ddos" in l or "dos" in l:
        return "ddos"
    if "patator" in l or "brute" in l:
        return "brute_force"
    return "other_attack"


# ----------------------------------------------------------------------------
# Synthetic CICIDS-style data
# ----------------------------------------------------------------------------
def synthetic_dataset(n_per_class=2500, seed=7):
    rng = np.random.default_rng(seed)
    rows, labels = [], []

    def add(label, n, gen):
        for _ in range(n):
            rows.append(gen())
            labels.append(label)

    def mk(dst_port, duration_ms, fwd, bwd, fwd_b, bwd_b, syn, ack, rst):
        total = max(fwd + bwd, 1)
        dur_s = max(duration_ms / 1000.0, 1e-3)
        sizes_mean = (fwd_b + bwd_b) / total
        std = abs(rng.normal(sizes_mean * 0.6, sizes_mean * 0.15 + 1))
        return [dst_port, duration_ms, fwd, bwd, fwd_b, bwd_b, sizes_mean, std, syn, ack, rst,
                total / dur_s, (fwd_b + bwd_b) / dur_s]

    web_ports = [80, 443, 443, 443, 53, 8080, 993, 25]

    def benign():
        fwd = int(rng.integers(2, 40)); bwd = int(rng.integers(2, 60))
        return mk(int(rng.choice(web_ports)), rng.uniform(50, 8000), fwd, bwd,
                  fwd * rng.uniform(60, 600), bwd * rng.uniform(80, 1400),
                  int(rng.integers(0, 2)), int(rng.integers(1, 30)), int(rng.integers(0, 2)))

    def portscan():
        return mk(int(rng.integers(1, 65535)), rng.uniform(0.05, 5), 1, int(rng.integers(0, 2)),
                  rng.uniform(0, 60), rng.uniform(0, 60), 1, 0, int(rng.integers(0, 2)))

    def ddos():
        fwd = int(rng.integers(3, 12)); bwd = int(rng.integers(0, 5))
        return mk(int(rng.choice([80, 443, 53, 8080])), rng.uniform(1, 60), fwd, bwd,
                  fwd * rng.uniform(0, 80), bwd * rng.uniform(0, 100), int(rng.integers(0, 3)), int(rng.integers(0, 3)), 0)

    def synflood():
        fwd = int(rng.integers(20, 200))
        return mk(int(rng.choice([80, 443, 22, 8080])), rng.uniform(5, 400), fwd, 0,
                  fwd * 60, 0, fwd, 0, int(rng.integers(0, 2)))

    def brute():
        fwd = int(rng.integers(6, 40)); bwd = int(rng.integers(6, 40))
        return mk(int(rng.choice([21, 22, 23, 3389, 445, 5900])), rng.uniform(300, 4000), fwd, bwd,
                  fwd * rng.uniform(40, 120), bwd * rng.uniform(40, 150), int(rng.integers(3, 12)),
                  int(rng.integers(5, 30)), int(rng.integers(2, 12)))

    def other():
        fwd = int(rng.integers(1, 15)); bwd = int(rng.integers(0, 15))
        return mk(int(rng.integers(1024, 65535)), rng.uniform(1000, 60000), fwd, bwd,
                  fwd * rng.uniform(300, 1500), bwd * rng.uniform(0, 200), int(rng.integers(0, 3)),
                  int(rng.integers(0, 10)), int(rng.integers(0, 3)))

    add("benign", n_per_class * 2, benign)
    add("port_scan", n_per_class, portscan)
    add("ddos", n_per_class, ddos)
    add("syn_flood", n_per_class, synflood)
    add("brute_force", n_per_class, brute)
    add("other_attack", n_per_class // 2, other)
    X = np.array(rows, dtype=float)
    # label noise: 2% flipped so metrics are not trivially 100%
    y = np.array(labels)
    flip = rng.random(len(y)) < 0.02
    y[flip] = rng.choice(CLASSES, size=int(flip.sum()))
    return X, y


def load_cic_csvs(paths, benign_cap=200000, attack_cap=60000):
    """Load real CICIDS2017 'MachineLearningCSV' files. Class-capped sampling keeps memory and training time sane."""
    import pandas as pd
    cols = list(CIC_COLUMNS) + ["Label"]
    frames = []
    for p in paths:
        df = pd.read_csv(p, skipinitialspace=True, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        df = df[cols].replace([np.inf, -np.inf], np.nan).dropna()
        df["cls"] = df["Label"].map(map_cic_label)
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    parts = []
    for cls, g in df.groupby("cls"):
        cap = benign_cap if cls == "benign" else attack_cap
        parts.append(g.sample(min(len(g), cap), random_state=1))
    df = pd.concat(parts, ignore_index=True)
    X = df[list(CIC_COLUMNS)].rename(columns=CIC_COLUMNS)[FEATURES].to_numpy(dtype=float)
    X[:, FEATURES.index("duration")] /= 1000.0  # CIC duration is microseconds; live flows use milliseconds
    return X, df["cls"].to_numpy()


# ----------------------------------------------------------------------------
# Training / inference
# ----------------------------------------------------------------------------
def train(X=None, y=None, source="synthetic CICIDS2017-style flows", save=True):
    if not SKLEARN_OK:
        raise RuntimeError("scikit-learn is not installed")
    if X is None:
        X, y = synthetic_dataset()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    scaler = StandardScaler().fit(np.log1p(np.abs(Xtr)))
    tf = lambda A: scaler.transform(np.log1p(np.abs(A)))

    clf = RandomForestClassifier(n_estimators=120, max_depth=18, n_jobs=-1, random_state=1, min_samples_leaf=2,
                                 class_weight="balanced").fit(tf(Xtr), ytr)
    pred = clf.predict(tf(Xte))
    acc = float(accuracy_score(yte, pred))
    report = classification_report(yte, pred, output_dict=True, zero_division=0)

    benign_tr = Xtr[ytr == "benign"]
    iso = IsolationForest(n_estimators=150, contamination=0.02, random_state=1).fit(tf(benign_tr))
    # anomaly detection quality on held-out: benign vs attack
    iso_pred = iso.predict(tf(Xte)) == -1
    is_attack = yte != "benign"
    tp = int((iso_pred & is_attack).sum()); fp = int((iso_pred & ~is_attack).sum())
    fn = int((~iso_pred & is_attack).sum())
    iso_prec = tp / max(tp + fp, 1); iso_rec = tp / max(tp + fn, 1)

    meta = {
        "source": source, "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "samples": int(len(X)), "accuracy": round(acc, 4),
        "per_class": {k: {"precision": round(v["precision"], 3), "recall": round(v["recall"], 3),
                          "support": int(v["support"])}
                      for k, v in report.items() if k in CLASSES},
        "class_counts": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))},
        "isolation_precision": round(iso_prec, 3), "isolation_recall": round(iso_rec, 3),
        "feature_importance": {f: round(float(i), 4) for f, i in
                               sorted(zip(FEATURES, clf.feature_importances_), key=lambda t: -t[1])},
    }
    bundle = {"scaler": scaler, "clf": clf, "iso": iso, "meta": meta}
    if save:
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(bundle, MODEL_PATH)
    return bundle


class Detector:
    """Loads (or trains) the model, scores flows, and aggregates live packets into flows."""

    def __init__(self, on_detection=None, flow_timeout=3.0, flow_max_age=10.0):
        self.bundle = None
        self.on_detection = on_detection
        self.flow_timeout = flow_timeout
        self.flow_max_age = flow_max_age
        self.flows = {}
        self._lock = threading.Lock()
        self._thread = None
        self._stop = False
        self.scored = 0
        self.flagged = 0
        self.min_packets = int(os.getenv("ML_MIN_PACKETS", "3"))
        self.anomaly_min = float(os.getenv("ML_ANOMALY_SCORE", "0.70"))
        self.min_confidence = float(os.getenv("ML_MIN_CONFIDENCE", "0.55"))

    # ---- model management --------------------------------------------------
    def ensure_model(self):
        if self.bundle is not None:
            return self.bundle
        if not SKLEARN_OK:
            return None
        if os.path.exists(MODEL_PATH):
            try:
                self.bundle = joblib.load(MODEL_PATH)
                return self.bundle
            except Exception:
                pass
        self.bundle = train()
        return self.bundle

    def retrain(self, X=None, y=None, source=None):
        self.bundle = train(X, y, source) if source else train(X, y)
        return self.bundle["meta"]

    @property
    def meta(self):
        b = self.ensure_model()
        return b["meta"] if b else {}

    # ---- scoring -----------------------------------------------------------
    def score(self, feats):
        """feats: dict of FEATURES -> value. Returns dict(label, confidence, anomaly_score, is_anomaly, probs)."""
        b = self.ensure_model()
        if not b:
            return None
        x = np.array([[float(feats.get(f, 0)) for f in FEATURES]])
        xs = b["scaler"].transform(np.log1p(np.abs(x)))
        probs = b["clf"].predict_proba(xs)[0]
        idx = int(np.argmax(probs))
        raw = float(b["iso"].score_samples(xs)[0])           # lower = more anomalous
        anomaly = float(-raw)                                # higher = more anomalous (about 0.3-0.8)
        is_anom = bool(b["iso"].predict(xs)[0] == -1)
        return {"label": str(b["clf"].classes_[idx]), "confidence": float(probs[idx]),
                "anomaly_score": round(anomaly, 4), "is_anomaly": is_anom,
                "probs": {str(c): round(float(p), 3) for c, p in zip(b["clf"].classes_, probs)}}

    # ---- live flow aggregation --------------------------------------------
    def feed(self, ev):
        """Add one packet event to its flow."""
        if ev.get("proto") not in ("TCP", "UDP", "ICMP") or not ev.get("src") or not ev.get("dst"):
            return
        now = ev.get("ts") or time.time()
        # one flow per connection (5-tuple), like CICFlowMeter
        key = (ev["src"], ev["dst"], ev.get("sport") or 0, ev.get("dport") or 0, ev["proto"])
        rkey = (ev["dst"], ev["src"], ev.get("dport") or 0, ev.get("sport") or 0, ev["proto"])
        flags = ev.get("flags") or ""
        ln = int(ev["payload"]) if ev.get("payload") is not None else max(int(ev.get("length") or 0) - 54, 0)  # payload bytes, like CIC
        with self._lock:
            fl = self.flows.get(key)
            if fl is None and rkey in self.flows:
                f2 = self.flows[rkey]
                f2["bwd"] += 1; f2["bwd_b"] += ln; f2["last"] = now
                if "A" in flags: f2["ack"] += 1
                return
            if fl is None:
                fl = self.flows[key] = {"first": now, "last": now, "fwd": 0, "bwd": 0, "fwd_b": 0,
                                        "bwd_b": 0, "syn": 0, "ack": 0, "rst": 0, "sizes": []}
            fl["fwd"] += 1; fl["fwd_b"] += ln; fl["last"] = now
            if len(fl["sizes"]) < 200: fl["sizes"].append(ln)
            if "S" in flags and "A" not in flags: fl["syn"] += 1
            if "A" in flags: fl["ack"] += 1
            if "R" in flags: fl["rst"] += 1

    @staticmethod
    def flow_features(key, fl):
        dur_ms = max((fl["last"] - fl["first"]) * 1000.0, 1.0)
        total = fl["fwd"] + fl["bwd"]
        sizes = fl["sizes"] or [0]
        return {"dst_port": key[3], "duration": dur_ms, "fwd_pkts": fl["fwd"], "bwd_pkts": fl["bwd"],
                "fwd_bytes": fl["fwd_b"], "bwd_bytes": fl["bwd_b"],
                "pkt_len_mean": float(np.mean(sizes)), "pkt_len_std": float(np.std(sizes)),
                "syn_count": fl["syn"], "ack_count": fl["ack"], "rst_count": fl["rst"],
                "pkts_per_s": total / (dur_ms / 1000.0), "bytes_per_s": (fl["fwd_b"] + fl["bwd_b"]) / (dur_ms / 1000.0)}

    def flush(self, now=None, force=False):
        """Score & drop expired flows. Returns list of detections that were flagged."""
        now = now or time.time()
        done = []
        with self._lock:
            for k, fl in list(self.flows.items()):
                if force or now - fl["last"] >= self.flow_timeout or now - fl["first"] >= self.flow_max_age:
                    done.append((k, fl)); del self.flows[k]
        flagged = []
        for key, fl in done:
            if fl["fwd"] + fl["bwd"] < self.min_packets:
                continue  # too little evidence for a flow-level verdict (scans/floods of 1-packet flows are caught by the rule detectors)
            feats = self.flow_features(key, fl)
            res = self.score(feats)
            if not res:
                continue
            self.scored += 1
            attack = res["label"] != "benign" and res["confidence"] >= self.min_confidence
            anomalous = res["is_anomaly"] and res["anomaly_score"] >= self.anomaly_min
            if attack or anomalous:
                self.flagged += 1
                det = {"src": key[0], "dst": key[1], "dport": key[3], "proto": key[4],
                       "features": feats, **res, "attack": attack, "anomalous": anomalous}
                flagged.append(det)
                if self.on_detection:
                    try:
                        self.on_detection(det)
                    except Exception as e:  # noqa
                        print(f"[AI] detection callback error: {e}")
        return flagged

    def start(self, interval=2.0):
        if self._thread and self._thread.is_alive():
            return
        self._stop = False

        def loop():
            while not self._stop:
                time.sleep(interval)
                try:
                    self.flush()
                except Exception as e:  # noqa
                    print(f"[AI] flush error: {e}")
        self._thread = threading.Thread(target=loop, daemon=True, name="sentinel-ai-flush")
        self._thread.start()

    def stop(self):
        self._stop = True
