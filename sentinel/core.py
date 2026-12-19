"""Glue: event pipeline (detectors + AI), live Socket.IO push, auto-blocking."""
import hmac
import os
import threading
import time
from datetime import datetime

from flask import Blueprint, jsonify, render_template, request, session

from database import db, SecurityAlert
from sentinel import blocker, ml
from sentinel.detectors import DetectionEngine
from sentinel.mitre import mitre_for
from sentinel.models import AIDetection, IPRule

bp = Blueprint("sentinel", __name__)
engine = DetectionEngine()
ai = ml.Detector()
_state = {"app": None, "socketio": None, "create_alert": None, "events": 0, "started": time.time()}
_traffic = {"pkts": 0, "last_emit": 0.0}

AI_TO_ALERT = {"port_scan": ("port_scan", "high"), "ddos": ("ddos", "critical"), "syn_flood": ("syn_flood", "critical"),
               "brute_force": ("brute_force", "high"), "other_attack": ("ml_attack", "high")}


def alert_dict(a):
    return {"id": a.id, "type": a.alert_type, "severity": a.severity, "title": a.title,
            "description": a.description, "source_ip": a.source_ip, "timestamp": a.timestamp.isoformat(),
            "mitre": mitre_for(a.alert_type)}


def emit(event, data):
    sio = _state["socketio"]
    if sio:
        try:
            sio.emit(event, data)
        except Exception as e:  # noqa
            print(f"[WS] emit failed: {e}")


def on_new_alert(alert):
    """Called (inside app context, after flush) for every new SecurityAlert: push live + auto-block."""
    d = alert_dict(alert)
    blocked = None
    if (blocker.auto_block_enabled() and alert.severity in ("critical", "high") and alert.source_ip
            and alert.alert_type in ("port_scan", "ddos", "syn_flood", "brute_force", "arp_spoof", "ml_attack", "c2_beacon")):
        rule, err = blocker.add_rule(alert.source_ip, "black", f"Auto-block: {alert.title}", source="auto", user="sentinel")
        if rule and not err:
            blocked = {"ip": rule.ip, "enforcement": rule.enforcement}
            d["auto_blocked"] = blocked
            emit("block", {"ip": rule.ip, "reason": rule.reason, "enforcement": rule.enforcement, "source": "auto"})
    emit("alert", d)


def raise_alert(alert_type, severity, title, description, source_ip):
    app = _state["app"]
    with app.app_context():
        a = _state["create_alert"](alert_type, severity, title, description, source_ip)
        db.session.commit()


_ai_seen = {}


def _on_ai_detection(det):
    app = _state["app"]
    k = (det["src"], det["label"])
    now = time.time()
    if now - _ai_seen.get(k, 0) < 30:
        return  # already reported this source/class recently
    _ai_seen[k] = now
    with app.app_context():
        import json
        shown = det["label"] if det["attack"] else "anomaly"
        row = AIDetection(src=det["src"], dst=det["dst"], dport=det["dport"], label=shown,
                          confidence=det["confidence"], anomaly_score=det["anomaly_score"],
                          is_anomaly=det["anomalous"], features=json.dumps({k: round(v, 2) for k, v in det["features"].items()}))
        db.session.add(row)
        db.session.commit()
        emit("ai_detection", {"id": row.id, "src": row.src, "dst": row.dst, "dport": row.dport, "label": row.label,
                              "confidence": round(row.confidence, 3), "anomaly_score": row.anomaly_score,
                              "is_anomaly": row.is_anomaly, "timestamp": row.timestamp.isoformat()})
        if det["attack"] and det["label"] in AI_TO_ALERT:
            t, sev = AI_TO_ALERT[det["label"]]
            raise_alert_in_ctx(t, sev, f"AI detected {det['label'].replace('_', ' ')} from {det['src']}",
                               f"Classifier {det['confidence']*100:.0f}% confident ({det['dst']}:{det['dport']}, "
                               f"{det['features']['fwd_pkts']} pkts, anomaly score {det['anomaly_score']})", det["src"])
        elif det["anomalous"]:
            raise_alert_in_ctx("ml_anomaly", "medium", f"AI anomaly: unusual flow from {det['src']}",
                               f"Isolation Forest flagged flow to {det['dst']}:{det['dport']} (score {det['anomaly_score']})", det["src"])


def raise_alert_in_ctx(t, sev, title, desc, ip):
    a = _state["create_alert"](t, sev, title, desc, ip)
    db.session.commit()


def handle_events(events):
    """Entry point from the UDP server: list of normalised packet events."""
    app = _state["app"]
    for ev in events:
        _state["events"] += 1
        _traffic["pkts"] += 1
        ai.feed(ev)
        for a in engine.process(ev):
            with app.app_context():
                raise_alert_in_ctx(a["alert_type"], a["severity"], a["title"], a["description"], a["source_ip"])
    now = time.time()
    if now - _traffic["last_emit"] > 1.0:
        emit("traffic", {"packets": _traffic["pkts"], "events": _state["events"], "ai_scored": ai.scored,
                         "ai_flagged": ai.flagged, "t": datetime.utcnow().strftime("%H:%M:%S")})
        _traffic["last_emit"] = now


def init(app, socketio, create_alert):
    _state.update(app=app, socketio=socketio, create_alert=create_alert)
    ai.on_detection = _on_ai_detection
    ai.ensure_model()
    ai.start()
    app.register_blueprint(bp)
    from sentinel import features
    features.init(app, ai, create_alert)
    with app.app_context():
        db.create_all()


# ------------------------------------------------------------------ pages / API
def _role():
    return session.get("role", "admin")


@bp.route("/ai-detection")
def ai_page():
    if "user_id" not in session:
        from flask import redirect, url_for
        return redirect(url_for("login"))
    return render_template("sentinel/ai_detection.html")


@bp.route("/blocklist")
def blocklist_page():
    if "user_id" not in session:
        from flask import redirect, url_for
        return redirect(url_for("login"))
    return render_template("sentinel/blocklist.html")


def _auth():
    if "user_id" in session:
        return True
    gw = os.getenv("GATEWAY_TOKEN", "").strip()
    tok = request.headers.get("X-Gateway-Token", "")
    return bool(gw) and hmac.compare_digest(tok, gw)


@bp.route("/api/ai/status")
def api_ai_status():
    if not _auth():
        return jsonify(error="auth"), 401
    meta = ai.meta
    since = datetime.utcnow().replace(hour=0, minute=0, second=0)
    return jsonify({"meta": meta, "scored": ai.scored, "flagged": ai.flagged, "live_flows": len(ai.flows),
                    "detections_today": AIDetection.query.filter(AIDetection.timestamp >= since).count(),
                    "detector_alerts": engine.stats()})


@bp.route("/api/ai/detections")
def api_ai_detections():
    if not _auth():
        return jsonify(error="auth"), 401
    rows = AIDetection.query.order_by(AIDetection.timestamp.desc()).limit(60).all()
    by = {}
    for r in AIDetection.query.with_entities(AIDetection.label).all():
        by[r[0]] = by.get(r[0], 0) + 1
    return jsonify({"detections": [{"id": r.id, "src": r.src, "dst": r.dst, "dport": r.dport, "label": r.label,
                                    "confidence": round(r.confidence or 0, 3), "anomaly_score": r.anomaly_score,
                                    "is_anomaly": r.is_anomaly, "timestamp": r.timestamp.isoformat()} for r in rows],
                    "by_label": by})


@bp.route("/api/ai/retrain", methods=["POST"])
def api_ai_retrain():
    if not _auth():
        return jsonify(error="auth"), 401
    return jsonify(ai.retrain())


@bp.route("/api/blocklist")
def api_blocklist():
    if not _auth():
        return jsonify(error="auth"), 401
    rules = IPRule.query.filter_by(active=True).order_by(IPRule.created_at.desc()).all()
    f = lambda r: {"id": r.id, "ip": r.ip, "kind": r.kind, "reason": r.reason, "source": r.source,
                   "enforcement": r.enforcement, "created_by": r.created_by, "created_at": r.created_at.isoformat()}
    return jsonify({"black": [f(r) for r in rules if r.kind == "black"], "white": [f(r) for r in rules if r.kind == "white"],
                    "auto_block": blocker.auto_block_enabled(), "enforce": blocker.enforce_enabled()})


@bp.route("/api/blocklist/add", methods=["POST"])
def api_blocklist_add():
    if not _auth():
        return jsonify(error="auth"), 401
    d = request.get_json(force=True, silent=True) or {}
    kind = "white" if d.get("kind") == "white" else "black"
    rule, err = blocker.add_rule(d.get("ip", ""), kind, d.get("reason", "Manual"), "manual", session.get("username"))
    if not rule:
        return jsonify(success=False, error=err), 400
    emit("block", {"ip": rule.ip, "reason": rule.reason, "enforcement": rule.enforcement, "source": "manual", "kind": kind})
    return jsonify(success=True, note=err)


@bp.route("/api/blocklist/<int:rule_id>/remove", methods=["POST"])
def api_blocklist_remove(rule_id):
    if not _auth():
        return jsonify(error="auth"), 401
    ok = blocker.remove_rule(rule_id)
    emit("block", {"removed": rule_id})
    return jsonify(success=ok)
