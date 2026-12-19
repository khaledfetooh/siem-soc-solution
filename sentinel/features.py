"""PCAP analysis, MITRE page, reports, user management and role enforcement."""
import hmac
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timedelta

from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, session, url_for

from database import db, User, SecurityAlert
from sentinel import pcap as pcap_mod, reports
from sentinel.mitre import MITRE_MAP, TACTIC_ORDER, mitre_for
from sentinel.models import PcapAnalysis

bp = Blueprint("features", __name__)
_ctx = {}
ROLES = ("admin", "analyst", "viewer")
ADMIN_ONLY = ("/users", "/api/users", "/api/agent/execute", "/api/attack/run", "/api/ai/retrain", "/api/delete")
MAX_PCAP_MB = 50


def init(app, ai, create_alert):
    _ctx.update(ai=ai, create_alert=create_alert)
    app.register_blueprint(bp)

    @app.before_request
    def _roles():
        """viewer = read only, analyst = operate, admin = everything (incl. users, command execution, attack lab)."""
        if "user_id" not in session or request.endpoint in (None, "static", "login", "logout"):
            return None
        role = session.get("role", "admin")
        path = request.path
        denied = (role != "admin" and path.startswith(ADMIN_ONLY)) or (role == "viewer" and request.method not in ("GET", "HEAD", "OPTIONS"))
        if not denied:
            return None
        if path.startswith("/api/"):
            return jsonify(success=False, error=f"Role '{role}' is not allowed to do this"), 403
        flash(f"Your role ({role}) does not have access to that page.", "error")
        return redirect(url_for("dashboard"))


def _gateway_ok():
    gw = os.getenv("GATEWAY_TOKEN", "").strip()
    return bool(gw) and hmac.compare_digest(request.headers.get("X-Gateway-Token", ""), gw)


def _login_needed():
    return "user_id" not in session and not _gateway_ok()


@bp.route("/pcap")
def pcap_page():
    if _login_needed():
        return redirect(url_for("login"))
    rows = PcapAnalysis.query.order_by(PcapAnalysis.timestamp.desc()).limit(10).all()
    return render_template("sentinel/pcap.html", history=rows)


@bp.route("/api/pcap/upload", methods=["POST"])
def api_pcap_upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(success=False, error="No file uploaded"), 400
    if not f.filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        return jsonify(success=False, error="Only .pcap / .pcapng files are accepted"), 400
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
    try:
        f.save(tmp.name)
        tmp.close()
        if os.path.getsize(tmp.name) > MAX_PCAP_MB * 1024 * 1024:
            return jsonify(success=False, error=f"File too large (max {MAX_PCAP_MB} MB)"), 400
        res = pcap_mod.analyse(tmp.name, _ctx["ai"])
    except Exception as e:
        return jsonify(success=False, error=f"Could not parse capture: {str(e)[:150]}"), 400
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    for a in res["alerts"]:
        a["mitre"] = mitre_for(a["alert_type"])
    for d in res["ai"]:
        pass
    push = request.form.get("push") == "1"
    if push:  # also raise them as real alerts (feeds live push + auto-block)
        for a in res["alerts"]:
            _ctx["create_alert"](a["alert_type"], a["severity"], a["title"] + " (PCAP)", a["description"], a["source_ip"])
        db.session.commit()
    row = PcapAnalysis(filename=os.path.basename(f.filename)[:200], packets=res["packets"], duration=res["duration"],
                       alerts_found=len(res["alerts"]), result_json=json.dumps(res), username=session.get("username"))
    db.session.add(row)
    db.session.commit()
    return jsonify(success=True, id=row.id, pushed=push, **res)


@bp.route("/api/pcap/<int:rid>")
def api_pcap_get(rid):
    if _login_needed():
        return jsonify(error="auth"), 401
    r = PcapAnalysis.query.get_or_404(rid)
    return jsonify(success=True, id=r.id, filename=r.filename, **json.loads(r.result_json))


@bp.route("/api/pcap/list")
def api_pcap_list():
    if _login_needed():
        return jsonify(error="auth"), 401
    rows = PcapAnalysis.query.order_by(PcapAnalysis.timestamp.desc()).limit(25).all()
    return jsonify({"analyses": [{
        "id": r.id, "filename": r.filename, "packets": r.packets, "duration": r.duration,
        "alerts_found": r.alerts_found, "username": r.username,
        "timestamp": r.timestamp.isoformat() if r.timestamp else None,
    } for r in rows]})


@bp.route("/mitre")
def mitre_page():
    if _login_needed():
        return redirect(url_for("login"))
    return render_template("sentinel/mitre.html")


@bp.route("/api/mitre/coverage")
def api_mitre():
    if _login_needed():
        return jsonify(error="auth"), 401
    since = datetime.utcnow() - timedelta(days=int(request.args.get("days", 30)))
    counts = Counter(a.alert_type for a in SecurityAlert.query.filter(SecurityAlert.timestamp >= since))
    tactics = {t: [] for t in TACTIC_ORDER}
    for typ, m in MITRE_MAP.items():
        tactics.setdefault(m["tactic"], []).append({**mitre_for(typ), "alert_type": typ, "hits": counts.get(typ, 0)})
    return jsonify({"tactics": [{"name": t, "techniques": tactics[t]} for t in TACTIC_ORDER if tactics.get(t)],
                    "total_hits": sum(counts[k] for k in MITRE_MAP if k in counts)})


@bp.route("/reports")
def reports_page():
    if _login_needed():
        return redirect(url_for("login"))
    return render_template("sentinel/reports.html")


@bp.route("/api/reports/pdf")
def api_report_pdf():
    if _login_needed():
        return jsonify(error="auth"), 401
    days = max(1, min(int(request.args.get("days", 7)), 365))
    data = reports.pdf_report(days, session.get("username", "admin"))
    return Response(data, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=sentinel-report-{datetime.utcnow():%Y%m%d}.pdf"})


@bp.route("/api/reports/csv/<kind>")
def api_report_csv(kind):
    if _login_needed():
        return jsonify(error="auth"), 401
    days = max(1, min(int(request.args.get("days", 7)), 365))
    try:
        body = reports.csv_export(kind, days)
    except ValueError:
        return jsonify(error="unknown report"), 404
    return Response(body, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=sentinel-{kind}-{datetime.utcnow():%Y%m%d}.csv"})


# ---------------------------------------------------------------- users
@bp.route("/users")
def users_page():
    if _login_needed():
        return redirect(url_for("login"))
    return render_template("sentinel/users.html", users=User.query.order_by(User.id).all(), roles=ROLES)


@bp.route("/api/users")
def api_users_list():
    if _login_needed():
        return jsonify(error="auth"), 401
    users = User.query.order_by(User.id).all()
    return jsonify({
        "users": [{"id": u.id, "username": u.username, "role": getattr(u, "role", "admin")} for u in users],
        "roles": list(ROLES),
    })


@bp.route("/api/users/add", methods=["POST"])
def api_user_add():
    d = request.get_json(force=True, silent=True) or {}
    name, pw, role = (d.get("username") or "").strip(), d.get("password") or "", d.get("role")
    if not name or len(name) > 60 or role not in ROLES:
        return jsonify(success=False, error="Valid username and role required"), 400
    if len(pw) < 8:
        return jsonify(success=False, error="Password must be at least 8 characters"), 400
    if User.query.filter_by(username=name).first():
        return jsonify(success=False, error="Username already exists"), 400
    u = User(username=name, role=role)
    u.set_password(pw)
    db.session.add(u)
    db.session.commit()
    return jsonify(success=True)


@bp.route("/api/users/<int:uid>/role", methods=["POST"])
def api_user_role(uid):
    d = request.get_json(force=True, silent=True) or {}
    u = User.query.get_or_404(uid)
    if d.get("role") not in ROLES:
        return jsonify(success=False, error="Invalid role"), 400
    if u.id == session.get("user_id") and d["role"] != "admin":
        return jsonify(success=False, error="You cannot demote yourself"), 400
    u.role = d["role"]
    db.session.commit()
    return jsonify(success=True)


@bp.route("/api/users/<int:uid>/delete", methods=["POST"])
def api_user_delete(uid):
    u = User.query.get_or_404(uid)
    if u.id == session.get("user_id"):
        return jsonify(success=False, error="You cannot delete yourself"), 400
    db.session.delete(u)
    db.session.commit()
    return jsonify(success=True)
