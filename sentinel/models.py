"""Extra database tables used by the Sentinel extension."""
from datetime import datetime
from database import db


class IPRule(db.Model):
    """Whitelist / blacklist entries. A blacklist entry means the IP is blocked."""
    __tablename__ = "ip_rules"
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(64), nullable=False, index=True)
    kind = db.Column(db.String(10), nullable=False)  # white | black
    reason = db.Column(db.String(255))
    source = db.Column(db.String(20), default="manual")  # manual | auto
    enforcement = db.Column(db.String(255))  # result of firewall command (or dry-run note)
    active = db.Column(db.Boolean, default=True)
    created_by = db.Column(db.String(80))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AIDetection(db.Model):
    """Flows scored by the ML engine."""
    __tablename__ = "ai_detections"
    id = db.Column(db.Integer, primary_key=True)
    src = db.Column(db.String(64))
    dst = db.Column(db.String(64))
    dport = db.Column(db.Integer)
    label = db.Column(db.String(40))
    confidence = db.Column(db.Float)
    anomaly_score = db.Column(db.Float)
    is_anomaly = db.Column(db.Boolean, default=False)
    features = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class PcapAnalysis(db.Model):
    __tablename__ = "pcap_analyses"
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255))
    packets = db.Column(db.Integer, default=0)
    duration = db.Column(db.Float, default=0)
    alerts_found = db.Column(db.Integer, default=0)
    result_json = db.Column(db.Text)
    username = db.Column(db.String(80))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
