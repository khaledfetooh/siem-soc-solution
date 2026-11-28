"""AI model sanity checks and PCAP analysis end to end (small, fast, no real dataset needed)."""
import os

import pytest

from sentinel import ml

pytest.importorskip("sklearn")


def test_model_trains_and_separates_classes():
    X, y = ml.synthetic_dataset(n_per_class=400, seed=7)
    bundle = ml.train(X, y, source="test", save=False)
    assert bundle["meta"]["accuracy"] > 0.9
    assert set(bundle["meta"]["per_class"]) <= set(ml.CLASSES)
    assert "benign" in bundle["meta"]["per_class"]


def test_scoring_returns_a_label_and_probabilities():
    X, y = ml.synthetic_dataset(n_per_class=300, seed=7)
    det = ml.Detector()
    det.bundle = ml.train(X, y, source="test", save=False)
    feats = dict(zip(ml.FEATURES, X[0]))
    out = det.score(feats)
    assert out["label"] in ml.CLASSES
    assert 0.0 <= out["confidence"] <= 1.0
    assert abs(sum(out["probs"].values()) - 1.0) < 0.05


def test_pcap_analysis_finds_port_scan(tmp_path):
    scapy = pytest.importorskip("scapy.all")
    from sentinel import pcap
    if pcap.PcapReader is None:
        pytest.skip("scapy PcapReader unavailable")
    pkts = []
    for i, port in enumerate(range(1, 80)):
        p = scapy.Ether() / scapy.IP(src="198.51.100.23", dst="192.168.1.10") / scapy.TCP(sport=40000 + i, dport=port, flags="S")
        p.time = 1_700_000_000.0 + i * 0.02
        pkts.append(p)
    path = os.path.join(tmp_path, "scan.pcap")
    scapy.wrpcap(path, pkts)
    det = ml.Detector()
    det.bundle = ml.train(*ml.synthetic_dataset(n_per_class=200, seed=7), source="test", save=False)
    result = pcap.analyse(path, det)
    assert result["packets"] == 79
    assert any(a["alert_type"] == "port_scan" for a in result["alerts"])
