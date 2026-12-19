"""
Flask Web Application for Security Agent Dashboard
"""
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
import os
from database import db, User, SecurityScan, Vulnerability, OpenPort, NetworkPacket, NetworkStatistics, SecurityAlert, CommandLog, AttackSimulation
import hmac
import json
import socket
import threading
import time
from datetime import datetime, timedelta
from collections import Counter
from functools import wraps
from security_utils import (
    calculate_threat_score, threat_level_from_score, check_port_scan,
    get_ip_geo, is_private_ip, generate_recommendations
)
from remediation import get_remediation_for_vuln, get_all_remediations
from attack_lab import ATTACK_DEFINITIONS, run_attack
from flask_socketio import SocketIO
from sentinel import core as sentinel_core
from sentinel.mitre import mitre_for

# Import Agent Service
try:
    from agent_service import (
        start_security_scan, stop_security_scan,
        start_network_monitoring, stop_network_monitoring,
        get_agent_status, get_interfaces,
        execute_command, get_hostname, run_attack_simulation
    )
    AGENT_SERVICE_AVAILABLE = True
except ImportError as e:
    print(f"[!] Agent service not available: {e}")
    AGENT_SERVICE_AVAILABLE = False

    def get_hostname():
        import platform
        return platform.node()

    def execute_command(command, timeout=30):
        import agent
        return agent.execute_shell_command(command, timeout=timeout)

    def run_attack_simulation(attack_id, target="127.0.0.1"):
        return run_attack(attack_id, target)

    def start_security_scan():
        return False, "Agent service not available"

    def stop_security_scan():
        return False, "Agent service not available"

    def start_network_monitoring(interface=None):
        return False, "Agent service not available"

    def stop_network_monitoring():
        return False, "Agent service not available"

    def get_agent_status():
        return {}

    def get_interfaces():
        return []

app = Flask(__name__)
_secret = os.getenv('SECRET_KEY', '').strip()
if not _secret or _secret in ('dev-secret-key-change-in-production', 'change-me-please'):
    # No usable key configured: generate a random one for this run (sessions reset on restart).
    import secrets as _secrets
    _secret = _secrets.token_hex(32)
    print("[SECURITY] SECRET_KEY not set -> using a random key for this run. Set SECRET_KEY in .env to keep sessions across restarts.")
app.config['SECRET_KEY'] = _secret
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///security_agent.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize database
db.init_app(app)

# Live push (Socket.IO)
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

# UDP Server Configuration (bind address configurable)
# Default is localhost only. To accept reports from other machines set UDP_BIND_IP=0.0.0.0
# AND set AGENT_TOKEN (shared secret) so only your agents can send data.
UDP_IP = os.getenv('UDP_BIND_IP', '127.0.0.1')
AGENT_TOKEN = os.getenv('AGENT_TOKEN', '').strip()
ENABLE_REMOTE_SHELL = os.getenv('ENABLE_REMOTE_SHELL', '0').strip().lower() in ('1', 'true', 'yes')
UDP_PORT = int(os.getenv('UDP_BIND_PORT', '5000'))
GATEWAY_TOKEN = os.getenv('GATEWAY_TOKEN', '').strip()

# Global variables for UDP server
udp_socket = None
udp_thread = None
udp_running = False

def gateway_authorized():
    tok = request.headers.get('X-Gateway-Token', '')
    return bool(GATEWAY_TOKEN) and hmac.compare_digest(tok, GATEWAY_TOKEN)


def login_required(f):
    """Decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session and not gateway_authorized():
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def init_db():
    """Initialize database with default admin user"""
    with app.app_context():
        db.create_all()
        # lightweight migration: add users.role to older databases
        try:
            from sqlalchemy import text
            cols = [r[1] for r in db.session.execute(text("PRAGMA table_info(users)"))]
            if 'role' not in cols:
                db.session.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(20) DEFAULT 'admin'"))
                db.session.commit()
        except Exception as e:
            print(f"[!] role migration: {e}")
        
        # Create default admin user if not exists
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(username='admin')
            admin.role = 'admin'
            pwd = os.getenv('ADMIN_PASSWORD', '').strip()
            generated = False
            if not pwd or pwd == 'admin123':
                # Never ship a known default password: generate a random one and show it once.
                import secrets as _secrets
                pwd = _secrets.token_urlsafe(9)
                generated = True
            admin.set_password(pwd)
            db.session.add(admin)
            db.session.commit()
            if generated:
                print("=" * 60)
                print(f"[SECURITY] Admin account created.  username: admin   password: {pwd}")
                print("[SECURITY] Shown only once. Set ADMIN_PASSWORD in .env to choose your own.")
                print("=" * 60)
            else:
                print("[OK] Admin user created with the password from ADMIN_PASSWORD")


def create_security_alert(alert_type, severity, title, description, source_ip=None):
    """Create a security alert if no duplicate in last 5 minutes"""
    cutoff = datetime.utcnow() - timedelta(minutes=5)
    existing = SecurityAlert.query.filter(
        SecurityAlert.alert_type == alert_type,
        SecurityAlert.title == title,
        SecurityAlert.timestamp >= cutoff
    ).first()
    if existing:
        return None
    alert = SecurityAlert(
        alert_type=alert_type,
        severity=severity,
        title=title,
        description=description,
        source_ip=source_ip
    )
    db.session.add(alert)
    db.session.flush()
    try:
        sentinel_core.on_new_alert(alert)
    except Exception as e:
        print(f"[!] sentinel hook error: {e}")
    return alert


def get_threat_context():
    """Gather metrics for threat score calculation"""
    last_24h = datetime.utcnow() - timedelta(hours=24)
    high_vulns = Vulnerability.query.filter_by(severity='HIGH').count()
    medium_vulns = Vulnerability.query.filter_by(severity='MEDIUM').count()
    low_vulns = Vulnerability.query.filter_by(severity='LOW').count()
    danger_packets = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Danger',
        NetworkPacket.timestamp >= last_24h
    ).count()
    medium_packets = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Medium',
        NetworkPacket.timestamp >= last_24h
    ).count()
    latest_scan = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).first()
    firewall_off = latest_scan and latest_scan.firewall_status == 'OFF'
    smb_enabled = latest_scan and latest_scan.smb_status == 'Enabled'
    active_alerts = SecurityAlert.query.filter_by(acknowledged=False).count()
    score = calculate_threat_score(
        high_vulns, medium_vulns, low_vulns,
        danger_packets, medium_packets,
        firewall_off, smb_enabled, active_alerts
    )
    level, color, icon = threat_level_from_score(score)
    return {
        'score': score,
        'level': level,
        'color': color,
        'icon': icon,
        'high_vulns': high_vulns,
        'medium_vulns': medium_vulns,
        'low_vulns': low_vulns,
        'danger_packets': danger_packets,
        'medium_packets': medium_packets,
        'active_alerts': active_alerts,
    }


def scan_threat_score(scan):
    """Calculate threat score for a single scan"""
    high = sum(1 for v in scan.vulnerabilities if v.severity == 'HIGH')
    medium = sum(1 for v in scan.vulnerabilities if v.severity == 'MEDIUM')
    low = sum(1 for v in scan.vulnerabilities if v.severity == 'LOW')
    return calculate_threat_score(
        high, medium, low, 0, 0,
        scan.firewall_status == 'OFF',
        scan.smb_status == 'Enabled'
    )

# ==========================
# Authentication Routes
# ==========================
@app.route('/healthz')
def healthz():
    return jsonify({'status': 'ok', 'service': 'sentinel-detection'})


@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role or 'admin'
            flash('Signed in successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Signed out successfully', 'info')
    return redirect(url_for('login'))

# ==========================
# Dashboard Routes
# ==========================
@app.route('/dashboard')
@login_required
def dashboard():
    # Get statistics for dashboard
    total_scans = SecurityScan.query.count()
    total_packets = NetworkPacket.query.count()
    
    # Get recent scans
    recent_scans = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).limit(5).all()
    
    # Get vulnerability statistics
    high_vulns = Vulnerability.query.filter_by(severity='HIGH').count()
    medium_vulns = Vulnerability.query.filter_by(severity='MEDIUM').count()
    low_vulns = Vulnerability.query.filter_by(severity='LOW').count()
    
    # Get risk level statistics (last 24 hours)
    last_24h = datetime.utcnow() - timedelta(hours=24)
    danger_packets = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Danger',
        NetworkPacket.timestamp >= last_24h
    ).count()
    medium_packets = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Medium',
        NetworkPacket.timestamp >= last_24h
    ).count()
    normal_packets = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Normal',
        NetworkPacket.timestamp >= last_24h
    ).count()
    
    # Get protocol statistics
    tcp_count = NetworkPacket.query.filter_by(protocol='TCP').count()
    udp_count = NetworkPacket.query.filter_by(protocol='UDP').count()
    icmp_count = NetworkPacket.query.filter_by(protocol='ICMP').count()

    threat = get_threat_context()
    recent_alerts = SecurityAlert.query.filter_by(acknowledged=False).order_by(
        SecurityAlert.timestamp.desc()
    ).limit(8).all()
    recommendations = generate_recommendations(scan=SecurityScan.query.order_by(
        SecurityScan.timestamp.desc()
    ).first())

    return render_template('dashboard.html',
                         total_scans=total_scans,
                         total_packets=total_packets,
                         recent_scans=recent_scans,
                         high_vulns=high_vulns,
                         medium_vulns=medium_vulns,
                         low_vulns=low_vulns,
                         danger_packets=danger_packets,
                         medium_packets=medium_packets,
                         normal_packets=normal_packets,
                         tcp_count=tcp_count,
                         udp_count=udp_count,
                         icmp_count=icmp_count,
                         threat=threat,
                         recent_alerts=recent_alerts,
                         recommendations=recommendations)

# ==========================
# Security Scan Routes (TAP 1)
# ==========================
@app.route('/security-scans')
@login_required
def security_scans():
    scans = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).all()
    scan_scores = {s.id: scan_threat_score(s) for s in scans}
    return render_template('security_scans.html', scans=scans, scan_scores=scan_scores)

@app.route('/security-scan/<int:scan_id>')
@login_required
def security_scan_detail(scan_id):
    scan = SecurityScan.query.get_or_404(scan_id)
    asset_data = json.loads(scan.asset_data) if scan.asset_data else {}
    checks_data = json.loads(scan.checks_data) if scan.checks_data else {}
    score = scan_threat_score(scan)
    level, color, icon = threat_level_from_score(score)
    recommendations = generate_recommendations(scan, checks_data)
    return render_template('security_scan_detail.html',
                         scan=scan,
                         asset_data=asset_data,
                         checks_data=checks_data,
                         threat_score=score,
                         threat_level=level,
                         threat_color=color,
                         recommendations=recommendations)

# ==========================
# Network Traffic Routes (TAP 2)
# ==========================
@app.route('/network-traffic')
@login_required
def network_traffic():
    page = request.args.get('page', 1, type=int)
    per_page = 50
    risk_filter = request.args.get('risk', '')
    protocol_filter = request.args.get('protocol', '')
    search = request.args.get('search', '')

    query = NetworkPacket.query
    if risk_filter:
        query = query.filter(NetworkPacket.risk_level == risk_filter)
    if protocol_filter:
        query = query.filter(NetworkPacket.protocol == protocol_filter)
    if search:
        like = f'%{search}%'
        query = query.filter(db.or_(
            NetworkPacket.source.like(like),
            NetworkPacket.destination.like(like),
            NetworkPacket.info.like(like),
            NetworkPacket.explanation.like(like)
        ))

    packets = query.order_by(NetworkPacket.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    danger_count = NetworkPacket.query.filter_by(risk_level='Danger').count()
    medium_count = NetworkPacket.query.filter_by(risk_level='Medium').count()
    normal_count = NetworkPacket.query.filter_by(risk_level='Normal').count()

    return render_template('network_traffic.html',
                         packets=packets,
                         risk_filter=risk_filter,
                         protocol_filter=protocol_filter,
                         search=search,
                         danger_count=danger_count,
                         medium_count=medium_count,
                         normal_count=normal_count)

@app.route('/api/delete/old-data', methods=['POST'])
@login_required
def api_delete_old_data():
    """Delete old data (older than 7 days)"""
    try:
        cutoff_date = datetime.utcnow() - timedelta(days=7)
        
        # Delete old packets
        deleted_packets = NetworkPacket.query.filter(NetworkPacket.timestamp < cutoff_date).delete()
        
        # Delete old scans (optional - you might want to keep all scans)
        # deleted_scans = SecurityScan.query.filter(SecurityScan.timestamp < cutoff_date).delete()
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'deleted_packets': deleted_packets,
            'message': f'Deleted {deleted_packets} old packets'
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/agent-control')
@login_required
def agent_control():
    """Agent control page"""
    if not AGENT_SERVICE_AVAILABLE:
        flash('Agent service is unavailable', 'error')
        return redirect(url_for('dashboard'))
    
    # Get agent status
    status = get_agent_status()
    
    # Get available interfaces
    interfaces = get_interfaces()
    
    return render_template('agent_control.html', 
                         status=status,
                         interfaces=interfaces)


# ==========================
# Response Center — Vuln Fix + Remote CMD
# ==========================
@app.route('/response-center')
@login_required
def response_center():
    """Security response center — HIGH vulns + remote terminal"""
    high_vulns = Vulnerability.query.filter_by(severity='HIGH').order_by(
        Vulnerability.timestamp.desc()
    ).all()
    medium_vulns = Vulnerability.query.filter_by(severity='MEDIUM').order_by(
        Vulnerability.timestamp.desc()
    ).limit(10).all()

    vuln_items = []
    for v in high_vulns + medium_vulns:
        scan = v.security_scan
        rem = get_remediation_for_vuln(v.vuln_type, v.severity)
        vuln_items.append({
            'id': v.id,
            'vuln_type': v.vuln_type,
            'severity': v.severity,
            'description': v.description,
            'hostname': scan.hostname if scan else 'Unknown',
            'primary_ip': scan.primary_ip if scan else '',
            'scan_id': scan.id if scan else None,
            'remediation': rem,
        })

    hostname = get_hostname()
    recent_cmds = CommandLog.query.order_by(CommandLog.timestamp.desc()).limit(20).all()

    return render_template('response_center.html',
                         vuln_items=vuln_items,
                         hostname=hostname,
                         recent_cmds=recent_cmds,
                         agent_available=True)


# ==========================
# Attack Lab
# ==========================
@app.route('/attack-lab')
@login_required
def attack_lab():
    """Attack simulation lab"""
    recent_attacks = AttackSimulation.query.order_by(
        AttackSimulation.timestamp.desc()
    ).limit(15).all()
    hostname = get_hostname()
    return render_template('attack_lab.html',
                         attacks=ATTACK_DEFINITIONS,
                         recent_attacks=recent_attacks,
                         hostname=hostname,
                         agent_available=True)


@app.route('/api/agent/execute', methods=['POST'])
@login_required
def api_execute_command():
    """Execute command on agent machine"""
    data = request.get_json() or {}
    command = (data.get('command') or '').strip()
    vuln_type = data.get('vuln_type', '')

    if not ENABLE_REMOTE_SHELL:
        return jsonify({'success': False,
                        'error': 'Remote shell is disabled. Set ENABLE_REMOTE_SHELL=1 to enable it (admin only, use only in an isolated lab).'}), 403
    if not command:
        return jsonify({'success': False, 'error': 'No command provided'}), 400

    result = execute_command(command)
    log = CommandLog(
        command=command,
        stdout=result.get('stdout', '')[:10000],
        stderr=result.get('stderr', '')[:5000],
        exit_code=result.get('exit_code'),
        hostname=result.get('hostname'),
        username=session.get('username'),
        vuln_type=vuln_type or None,
    )
    db.session.add(log)
    db.session.commit()

    return jsonify(result)


@app.route('/api/agent/terminal/history')
@login_required
def api_terminal_history():
    logs = CommandLog.query.order_by(CommandLog.timestamp.desc()).limit(50).all()
    return jsonify({'history': [{
        'id': l.id,
        'command': l.command,
        'stdout': l.stdout,
        'stderr': l.stderr,
        'exit_code': l.exit_code,
        'hostname': l.hostname,
        'timestamp': l.timestamp.isoformat(),
    } for l in logs]})


@app.route('/api/attack/run', methods=['POST'])
@login_required
def api_run_attack():
    """Run attack simulation"""
    data = request.get_json() or {}
    attack_id = data.get('attack_id')
    target = data.get('target', '127.0.0.1')

    if attack_id not in ATTACK_DEFINITIONS:
        return jsonify({'success': False, 'error': 'Unknown attack'}), 400

    if target not in ('127.0.0.1', 'localhost'):
        target = '127.0.0.1'

    result = run_attack_simulation(attack_id, target)

    sim = AttackSimulation(
        attack_type=attack_id,
        target=target,
        success=result.get('success', False),
        detected=result.get('detected', False),
        risk_level=result.get('risk_level', 'low'),
        summary=result.get('summary', ''),
        log_output=result.get('log', '')[:15000],
        recommendation=result.get('recommendation', ''),
        username=session.get('username'),
    )
    db.session.add(sim)

    if result.get('detected'):
        create_security_alert(
            'attack_detected', result.get('risk_level', 'medium'),
            f'Attack simulation: {ATTACK_DEFINITIONS[attack_id]["name"]}',
            result.get('summary', ''),
            target
        )
    db.session.commit()

    return jsonify(result)


@app.route('/api/attack/history')
@login_required
def api_attack_history():
    sims = AttackSimulation.query.order_by(AttackSimulation.timestamp.desc()).limit(20).all()
    return jsonify({'attacks': [{
        'id': s.id,
        'attack_type': s.attack_type,
        'target': s.target,
        'success': s.success,
        'detected': s.detected,
        'risk_level': s.risk_level,
        'summary': s.summary,
        'log_output': s.log_output,
        'recommendation': s.recommendation,
        'timestamp': s.timestamp.isoformat(),
    } for s in sims]})


@app.route('/api/remediation/<vuln_type>')
@login_required
def api_remediation(vuln_type):
    return jsonify(get_remediation_for_vuln(vuln_type))


@app.route('/debug/data')
@login_required
def debug_data():
    """Debug page to check received data"""
    total_scans = SecurityScan.query.count()
    total_packets = NetworkPacket.query.count()
    recent_scans = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).limit(5).all()
    recent_packets = NetworkPacket.query.order_by(NetworkPacket.timestamp.desc()).limit(10).all()
    
    return render_template('debug_data.html',
                         total_scans=total_scans,
                         total_packets=total_packets,
                         recent_scans=recent_scans,
                         recent_packets=recent_packets)

@app.route('/network-statistics')
@login_required
def network_statistics():
    # Get statistics for charts
    last_24h = datetime.utcnow() - timedelta(hours=24)
    
    # Protocol distribution
    protocol_stats = db.session.query(
        NetworkPacket.protocol,
        db.func.count(NetworkPacket.id)
    ).filter(
        NetworkPacket.timestamp >= last_24h
    ).group_by(NetworkPacket.protocol).all()
    
    # Risk level distribution
    risk_stats = db.session.query(
        NetworkPacket.risk_level,
        db.func.count(NetworkPacket.id)
    ).filter(
        NetworkPacket.timestamp >= last_24h
    ).group_by(NetworkPacket.risk_level).all()
    
    # Top source IPs
    top_sources = db.session.query(
        NetworkPacket.source,
        db.func.count(NetworkPacket.id).label('count')
    ).filter(
        NetworkPacket.timestamp >= last_24h
    ).group_by(NetworkPacket.source).order_by(db.desc('count')).limit(10).all()
    
    # Top destinations
    top_destinations = db.session.query(
        NetworkPacket.destination,
        db.func.count(NetworkPacket.id).label('count')
    ).filter(
        NetworkPacket.timestamp >= last_24h
    ).group_by(NetworkPacket.destination).order_by(db.desc('count')).limit(10).all()
    
    return render_template('network_statistics.html',
                         protocol_stats=protocol_stats,
                         risk_stats=risk_stats,
                         top_sources=top_sources,
                         top_destinations=top_destinations)

# ==========================
# API Routes for Charts
# ==========================
@app.route('/api/charts/vulnerabilities')
@login_required
def api_vulnerabilities_chart():
    high = Vulnerability.query.filter_by(severity='HIGH').count()
    medium = Vulnerability.query.filter_by(severity='MEDIUM').count()
    low = Vulnerability.query.filter_by(severity='LOW').count()
    
    return jsonify({
        'labels': ['High', 'Medium', 'Low'],
        'data': [high, medium, low]
    })

@app.route('/api/charts/risk-levels')
@login_required
def api_risk_levels_chart():
    last_24h = datetime.utcnow() - timedelta(hours=24)
    danger = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Danger',
        NetworkPacket.timestamp >= last_24h
    ).count()
    medium = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Medium',
        NetworkPacket.timestamp >= last_24h
    ).count()
    normal = NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Normal',
        NetworkPacket.timestamp >= last_24h
    ).count()
    
    return jsonify({
        'labels': ['Danger', 'Medium', 'Normal'],
        'data': [danger, medium, normal]
    })

@app.route('/api/charts/protocols')
@login_required
def api_protocols_chart():
    last_24h = datetime.utcnow() - timedelta(hours=24)
    stats = db.session.query(
        NetworkPacket.protocol,
        db.func.count(NetworkPacket.id)
    ).filter(
        NetworkPacket.timestamp >= last_24h
    ).group_by(NetworkPacket.protocol).all()
    
    labels = [s[0] or 'Unknown' for s in stats]
    data = [s[1] for s in stats]
    
    return jsonify({
        'labels': labels,
        'data': data
    })

# ==========================
# Agent Control API Routes
# ==========================
@app.route('/api/agent/status')
@login_required
def api_agent_status():
    """Get agent status"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    status = get_agent_status()
    return jsonify(status)

@app.route('/api/agent/scan/start', methods=['POST'])
@login_required
def api_start_scan():
    """Start security scan"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    success, message = start_security_scan()
    return jsonify({'success': success, 'message': message})

@app.route('/api/agent/scan/stop', methods=['POST'])
@login_required
def api_stop_scan():
    """Stop security scan"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    success, message = stop_security_scan()
    return jsonify({'success': success, 'message': message})

@app.route('/api/agent/monitor/start', methods=['POST'])
@login_required
def api_start_monitor():
    """Start network monitoring"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    data = request.get_json() or {}
    interface = data.get('interface', None)
    
    success, message = start_network_monitoring(interface)
    return jsonify({'success': success, 'message': message})

@app.route('/api/agent/monitor/stop', methods=['POST'])
@login_required
def api_stop_monitor():
    """Stop network monitoring"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    success, message = stop_network_monitoring()
    return jsonify({'success': success, 'message': message})

@app.route('/api/agent/interfaces')
@login_required
def api_get_interfaces():
    """Get available network interfaces"""
    if not AGENT_SERVICE_AVAILABLE:
        return jsonify({'error': 'Agent service not available'}), 503
    
    interfaces = get_interfaces()
    return jsonify({'interfaces': interfaces})

@app.route('/api/stats/quick')
@login_required
def api_quick_stats():
    """Quick stats for auto-refresh"""
    threat = get_threat_context()
    last_scan = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).first()
    last_packet = NetworkPacket.query.order_by(NetworkPacket.timestamp.desc()).first()
    return jsonify({
        'total_scans': SecurityScan.query.count(),
        'total_packets': NetworkPacket.query.count(),
        'high_vulns': threat['high_vulns'],
        'medium_vulns': threat['medium_vulns'],
        'low_vulns': threat['low_vulns'],
        'danger_packets': threat['danger_packets'],
        'medium_packets': threat['medium_packets'],
        'active_alerts': threat['active_alerts'],
        'threat_score': threat['score'],
        'threat_level': threat['level'],
        'last_scan_time': last_scan.timestamp.isoformat() if last_scan else None,
        'last_packet_time': last_packet.timestamp.isoformat() if last_packet else None
    })


# ==========================
# Security API Routes
# ==========================
@app.route('/api/security/threat-score')
@login_required
def api_threat_score():
    return jsonify(get_threat_context())


@app.route('/api/security/alerts')
@login_required
def api_security_alerts():
    unack_only = request.args.get('unacknowledged', '0') == '1'
    query = SecurityAlert.query
    if unack_only:
        query = query.filter_by(acknowledged=False)
    alerts = query.order_by(SecurityAlert.timestamp.desc()).limit(50).all()
    return jsonify({
        'alerts': [{
            'id': a.id,
            'type': a.alert_type,
            'severity': a.severity,
            'title': a.title,
            'description': a.description,
            'source_ip': a.source_ip,
            'acknowledged': a.acknowledged,
            'timestamp': a.timestamp.isoformat(),
            'mitre': mitre_for(a.alert_type),
        } for a in alerts],
        'count': len(alerts),
        'unacknowledged': SecurityAlert.query.filter_by(acknowledged=False).count()
    })


@app.route('/api/security/alerts/<int:alert_id>/acknowledge', methods=['POST'])
@login_required
def api_acknowledge_alert(alert_id):
    alert = SecurityAlert.query.get_or_404(alert_id)
    alert.acknowledged = True
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/security/alerts/acknowledge-all', methods=['POST'])
@login_required
def api_acknowledge_all_alerts():
    SecurityAlert.query.filter_by(acknowledged=False).update({'acknowledged': True})
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/security/timeline')
@login_required
def api_security_timeline():
    """Security events timeline (last 48 hours)"""
    cutoff = datetime.utcnow() - timedelta(hours=48)
    events = []

    for scan in SecurityScan.query.filter(SecurityScan.timestamp >= cutoff).order_by(SecurityScan.timestamp.desc()).limit(10):
        events.append({
            'type': 'scan',
            'severity': 'high' if scan.total_vulnerabilities > 0 else 'low',
            'title': f'Security scan: {scan.hostname or "Unknown"}',
            'description': f'{scan.total_vulnerabilities} vulnerabilities — Firewall: {scan.firewall_status}',
            'timestamp': scan.timestamp.isoformat(),
            'icon': 'shield-check'
        })

    for alert in SecurityAlert.query.filter(SecurityAlert.timestamp >= cutoff).order_by(SecurityAlert.timestamp.desc()).limit(15):
        events.append({
            'type': 'alert',
            'severity': alert.severity,
            'title': alert.title,
            'description': alert.description,
            'timestamp': alert.timestamp.isoformat(),
            'icon': 'exclamation-triangle'
        })

    for pkt in NetworkPacket.query.filter(
        NetworkPacket.risk_level == 'Danger',
        NetworkPacket.timestamp >= cutoff
    ).order_by(NetworkPacket.timestamp.desc()).limit(10):
        events.append({
            'type': 'packet',
            'severity': 'high',
            'title': f'Dangerous packet: {pkt.protocol}',
            'description': (pkt.explanation or pkt.info or '')[:120],
            'timestamp': pkt.timestamp.isoformat(),
            'icon': 'broadcast'
        })

    events.sort(key=lambda x: x['timestamp'], reverse=True)
    return jsonify({'events': events[:25]})


@app.route('/api/charts/live-traffic')
@login_required
def api_live_traffic():
    """Packet counts per minute for last 30 minutes"""
    now = datetime.utcnow()
    labels = []
    data = []
    danger_data = []
    for i in range(29, -1, -1):
        start = now - timedelta(minutes=i + 1)
        end = now - timedelta(minutes=i)
        labels.append(end.strftime('%H:%M'))
        count = NetworkPacket.query.filter(
            NetworkPacket.timestamp >= start,
            NetworkPacket.timestamp < end
        ).count()
        danger = NetworkPacket.query.filter(
            NetworkPacket.timestamp >= start,
            NetworkPacket.timestamp < end,
            NetworkPacket.risk_level == 'Danger'
        ).count()
        data.append(count)
        danger_data.append(danger)
    return jsonify({'labels': labels, 'data': data, 'danger': danger_data})


@app.route('/api/charts/heatmap')
@login_required
def api_heatmap():
    """Traffic heatmap: hour x day for last 7 days"""
    now = datetime.utcnow()
    heatmap = []
    for day_offset in range(6, -1, -1):
        day_start = (now - timedelta(days=day_offset)).replace(hour=0, minute=0, second=0, microsecond=0)
        day_label = day_start.strftime('%a %m/%d')
        hours = []
        for hour in range(24):
            h_start = day_start + timedelta(hours=hour)
            h_end = h_start + timedelta(hours=1)
            count = NetworkPacket.query.filter(
                NetworkPacket.timestamp >= h_start,
                NetworkPacket.timestamp < h_end
            ).count()
            hours.append(count)
        heatmap.append({'day': day_label, 'hours': hours})
    return jsonify({'heatmap': heatmap})


@app.route('/api/geoip/<path:ip>')
@login_required
def api_geoip(ip):
    return jsonify(get_ip_geo(ip.split(':')[0]))


@app.route('/api/scans')
@login_required
def api_scans_list():
    scans = SecurityScan.query.order_by(SecurityScan.timestamp.desc()).all()
    out = []
    for s in scans:
        score = scan_threat_score(s)
        level, color, icon = threat_level_from_score(score)
        out.append({
            'id': s.id,
            'hostname': s.hostname,
            'os': s.os,
            'primary_ip': s.primary_ip,
            'firewall_status': s.firewall_status,
            'smb_status': s.smb_status,
            'total_vulnerabilities': s.total_vulnerabilities,
            'timestamp': s.timestamp.isoformat() if s.timestamp else None,
            'score': score,
            'level': level,
            'color': color,
        })
    return jsonify({'scans': out, 'count': len(out)})


@app.route('/api/scans/<int:scan_id>')
@login_required
def api_scan_detail(scan_id):
    scan = SecurityScan.query.get_or_404(scan_id)
    asset_data = json.loads(scan.asset_data) if scan.asset_data else {}
    checks_data = json.loads(scan.checks_data) if scan.checks_data else {}
    score = scan_threat_score(scan)
    level, color, icon = threat_level_from_score(score)
    vulns = [{
        'id': v.id,
        'vuln_type': v.vuln_type,
        'severity': v.severity,
        'description': v.description,
    } for v in Vulnerability.query.filter_by(security_scan_id=scan.id).all()]
    return jsonify({
        'id': scan.id,
        'hostname': scan.hostname,
        'os': scan.os,
        'architecture': scan.architecture,
        'processor': scan.processor,
        'primary_ip': scan.primary_ip,
        'primary_mac': scan.primary_mac,
        'firewall_status': scan.firewall_status,
        'smb_status': scan.smb_status,
        'total_vulnerabilities': scan.total_vulnerabilities,
        'timestamp': scan.timestamp.isoformat() if scan.timestamp else None,
        'asset_data': asset_data,
        'checks_data': checks_data,
        'vulnerabilities': vulns,
        'score': score,
        'level': level,
        'color': color,
        'recommendations': generate_recommendations(scan, checks_data),
    })


@app.route('/api/packets')
@login_required
def api_packets_list():
    page = request.args.get('page', 1, type=int)
    per_page = min(request.args.get('per_page', 50, type=int), 200)
    risk_filter = request.args.get('risk', '')
    protocol_filter = request.args.get('protocol', '')
    search = request.args.get('search', '')
    query = NetworkPacket.query
    if risk_filter:
        query = query.filter(NetworkPacket.risk_level == risk_filter)
    if protocol_filter:
        query = query.filter(NetworkPacket.protocol == protocol_filter)
    if search:
        like = f'%{search}%'
        query = query.filter(db.or_(
            NetworkPacket.source.like(like),
            NetworkPacket.destination.like(like),
            NetworkPacket.info.like(like),
            NetworkPacket.explanation.like(like)
        ))
    pg = query.order_by(NetworkPacket.timestamp.desc()).paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({
        'packets': [{
            'id': p.id,
            'packet_number': p.packet_number,
            'timestamp': p.timestamp.isoformat() if p.timestamp else None,
            'source': p.source,
            'destination': p.destination,
            'protocol': p.protocol,
            'length': p.length,
            'risk_level': p.risk_level,
            'info': p.info,
            'explanation': p.explanation,
        } for p in pg.items],
        'page': pg.page,
        'pages': pg.pages,
        'total': pg.total,
        'danger_count': NetworkPacket.query.filter_by(risk_level='Danger').count(),
        'medium_count': NetworkPacket.query.filter_by(risk_level='Medium').count(),
        'normal_count': NetworkPacket.query.filter_by(risk_level='Normal').count(),
    })


@app.route('/api/response/vulns')
@login_required
def api_response_vulns():
    high_vulns = Vulnerability.query.filter_by(severity='HIGH').order_by(Vulnerability.timestamp.desc()).all()
    medium_vulns = Vulnerability.query.filter_by(severity='MEDIUM').order_by(Vulnerability.timestamp.desc()).limit(10).all()
    items = []
    for v in high_vulns + medium_vulns:
        scan = v.security_scan
        items.append({
            'id': v.id,
            'vuln_type': v.vuln_type,
            'severity': v.severity,
            'description': v.description,
            'hostname': scan.hostname if scan else 'Unknown',
            'primary_ip': scan.primary_ip if scan else '',
            'scan_id': scan.id if scan else None,
            'remediation': get_remediation_for_vuln(v.vuln_type, v.severity),
        })
    return jsonify({'vulns': items, 'hostname': get_hostname(), 'remote_shell': ENABLE_REMOTE_SHELL})


@app.route('/api/stats/network')
@login_required
def api_network_stats():
    last_24h = datetime.utcnow() - timedelta(hours=24)
    protocol_stats = db.session.query(
        NetworkPacket.protocol, db.func.count(NetworkPacket.id)
    ).filter(NetworkPacket.timestamp >= last_24h).group_by(NetworkPacket.protocol).all()
    risk_stats = db.session.query(
        NetworkPacket.risk_level, db.func.count(NetworkPacket.id)
    ).filter(NetworkPacket.timestamp >= last_24h).group_by(NetworkPacket.risk_level).all()
    top_sources = db.session.query(
        NetworkPacket.source, db.func.count(NetworkPacket.id).label('count')
    ).filter(NetworkPacket.timestamp >= last_24h).group_by(NetworkPacket.source).order_by(db.desc('count')).limit(10).all()
    top_destinations = db.session.query(
        NetworkPacket.destination, db.func.count(NetworkPacket.id).label('count')
    ).filter(NetworkPacket.timestamp >= last_24h).group_by(NetworkPacket.destination).order_by(db.desc('count')).limit(10).all()
    return jsonify({
        'protocols': [{'name': p[0] or 'Unknown', 'count': p[1]} for p in protocol_stats],
        'risk': [{'name': r[0] or 'Unknown', 'count': r[1]} for r in risk_stats],
        'top_sources': [{'ip': s[0] or 'Unknown', 'count': s[1]} for s in top_sources],
        'top_destinations': [{'ip': d[0] or 'Unknown', 'count': d[1]} for d in top_destinations],
    })


@app.route('/api/attack/definitions')
@login_required
def api_attack_definitions():
    return jsonify({'attacks': [{'id': k, **v} for k, v in ATTACK_DEFINITIONS.items()]})

# ==========================
# UDP Server for Receiving Agent Data
# ==========================
def udp_server():
    """UDP server to receive data from agent"""
    global udp_socket, udp_running
    
    try:
        # Close existing socket if any
        if udp_socket:
            try:
                udp_socket.close()
            except:
                pass
        
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp_socket.bind((UDP_IP, UDP_PORT))
        udp_socket.settimeout(1.0)  # Timeout to allow checking for shutdown
        
        udp_running = True
        print(f"[UDP] Server listening on {UDP_IP}:{UDP_PORT}")
        
        while udp_running:
            try:
                data, addr = udp_socket.recvfrom(65535)
                print(f"[UDP] ========================================")
                print(f"[UDP] ✅ Received {len(data)} bytes from {addr[0]}:{addr[1]}")
                try:
                    report = json.loads(data.decode('utf-8'))
                    if AGENT_TOKEN and not (isinstance(report, dict) and hmac.compare_digest(str(report.get('token', '')), AGENT_TOKEN)):
                        print(f"[UDP] Dropped report from {addr[0]}: missing or wrong AGENT_TOKEN")
                        continue
                    print(f"[UDP] Report type: {report.get('type', 'unknown')}")
                    print(f"[UDP] Report keys: {list(report.keys())}")
                    process_agent_report(report, addr)
                except json.JSONDecodeError as e:
                    print(f"[UDP] ❌ Invalid JSON from {addr}: {e}")
                    print(f"[UDP] Data preview: {data[:200]}...")  # Print first 200 bytes
                except Exception as e:
                    print(f"[UDP] ❌ Error processing report: {e}")
                    import traceback
                    traceback.print_exc()
                print(f"[UDP] ========================================")
            except socket.timeout:
                continue
            except Exception as e:
                if udp_running:
                    print(f"[!] UDP Server error: {e}")
                break
    except OSError as e:
        if "10048" in str(e) or "Address already in use" in str(e):
            print(f"[!] UDP Port {UDP_PORT} already in use. Waiting...")
            time.sleep(2)
        else:
            print(f"[!] UDP Server error: {e}")
    finally:
        if udp_socket:
            try:
                udp_socket.close()
            except:
                pass
        udp_running = False

def process_agent_report(report, addr):
    """Process reports from agent and save to database"""
    # Use application context since this runs in a separate thread
    with app.app_context():
        try:
            report_type = report.get('type')
            print(f"[DB] ========================================")
            print(f"[DB] Processing report type: {report_type} from {addr[0]}")
            print(f"[DB] Report keys: {list(report.keys())}")
            
            if report_type == 'detailed_asset_info':
                # Save security scan data
                asset = report.get('asset', {})
                checks = report.get('checks', {})
                
                scan = SecurityScan(
                    hostname=asset.get('hostname'),
                    os=asset.get('os'),
                    architecture=asset.get('architecture'),
                    processor=asset.get('processor'),
                    primary_ip=asset.get('primary_ip'),
                    primary_mac=asset.get('primary_mac'),
                    firewall_status=checks.get('firewall'),
                    smb_status=checks.get('smb'),
                    total_vulnerabilities=checks.get('vulnerability_scan', {}).get('total_vulnerabilities', 0),
                    asset_data=json.dumps(asset),
                    checks_data=json.dumps(checks),
                    # Use UTC timestamp for DB records
                    timestamp=datetime.utcnow()
                )
                db.session.add(scan)
                db.session.flush()  # Get scan.id
                
                # Save vulnerabilities
                vuln_scan = checks.get('vulnerability_scan', {})
                for vuln in vuln_scan.get('vulnerabilities', []):
                    vulnerability = Vulnerability(
                        security_scan_id=scan.id,
                        vuln_type=vuln.get('type'),
                        severity=vuln.get('severity'),
                        description=vuln.get('description')
                    )
                    db.session.add(vulnerability)
                
                # Save open ports
                for port_info in checks.get('open_ports', []):
                    open_port = OpenPort(
                        security_scan_id=scan.id,
                        port=port_info.get('port'),
                        service=port_info.get('service'),
                        description=port_info.get('description'),
                        status=port_info.get('status')
                    )
                    db.session.add(open_port)
                
                db.session.commit()
                print(f"[DB] ✅ Saved security scan from {addr[0]} (ID: {scan.id})")
                print(f"[DB] Hostname: {scan.hostname}")
                print(f"[DB] Vulnerabilities: {scan.total_vulnerabilities}")

                if checks.get('firewall') == 'OFF':
                    create_security_alert(
                        'firewall_off', 'critical',
                        'Windows Firewall disabled',
                        f'Windows Firewall is disabled on {asset.get("hostname", "Unknown")}',
                        asset.get('primary_ip')
                    )
                for vuln in vuln_scan.get('vulnerabilities', []):
                    if vuln.get('severity') == 'HIGH':
                        create_security_alert(
                            'high_vuln', 'high',
                            f'High vulnerability: {vuln.get("type")}',
                            vuln.get('description', ''),
                            asset.get('primary_ip')
                        )
                db.session.commit()
                print(f"[DB] ========================================")
            
            elif report_type == 'sniffer_packet':
                proto_counts = report.get('proto_counts', {})
                protocol = report.get('protocol') or 'Unknown'
                if protocol == 'Unknown' and proto_counts:
                    protocol = max(proto_counts.items(), key=lambda x: x[1])[0]

                top_talkers = report.get('top_talkers', {})
                source_ip = report.get('source') or addr[0]
                dest_ip = report.get('destination', 'Unknown')
                if dest_ip == 'Unknown' and top_talkers:
                    sorted_talkers = sorted(top_talkers.items(), key=lambda x: x[1], reverse=True)
                    if sorted_talkers:
                        source_ip = report.get('source') or sorted_talkers[0][0]
                        if len(sorted_talkers) > 1:
                            dest_ip = sorted_talkers[1][0]

                risk_level = report.get('risk_level', 'Normal')
                explanation = report.get('explanation', '')

                packet = NetworkPacket(
                    packet_number=report.get('total_packets', 0),
                    source=source_ip,
                    destination=dest_ip,
                    protocol=protocol,
                    length=report.get('length', 0),
                    risk_level=risk_level,
                    info=explanation[:200],
                    site=report.get('site', '-'),
                    explanation=explanation[:500],
                    total_packets=report.get('total_packets', 0),
                    proto_counts=json.dumps(proto_counts),
                    top_talkers=json.dumps(top_talkers)
                )
                db.session.add(packet)

                if risk_level == 'Danger':
                    create_security_alert(
                        'danger_packet', 'high',
                        f'Dangerous network traffic ({protocol})',
                        explanation[:300],
                        source_ip
                    )

                port_scan = check_port_scan(source_ip, dest_ip)
                if port_scan:
                    create_security_alert(
                        'port_scan', 'critical',
                        f'Port scan detected from {port_scan["source_ip"]}',
                        f'{port_scan["ports_scanned"]} ports scanned: {", ".join(port_scan["ports"][:5])}',
                        port_scan['source_ip']
                    )

                db.session.commit()
                print(f"[OK] Saved network packet #{packet.packet_number} ({protocol}, {risk_level})")
            elif report_type == 'sentinel_events':
                sentinel_core.handle_events(report.get('events', []))
            else:
                print(f"[!] Unknown report type: {report_type}")
            
        except Exception as e:
            db.session.rollback()
            print(f"[!] Error saving report to database: {e}")
            import traceback
            traceback.print_exc()

def start_udp_server():
    """Start UDP server in background thread"""
    global udp_thread, udp_running
    
    # Stop existing server if running
    if udp_running:
        udp_running = False
        time.sleep(0.5)
    
    # Wait for thread to finish
    if udp_thread and udp_thread.is_alive():
        time.sleep(1)
    
    # Start new thread
    if udp_thread is None or not udp_thread.is_alive():
        udp_thread = threading.Thread(target=udp_server, daemon=True)
        udp_thread.start()
        time.sleep(0.5)  # Give it time to start
        print("[OK] UDP Server thread started")


# Ensure DB initialization and UDP server start when app is loaded.
# Some Flask environments may not expose `before_first_request`; use a
# `before_request` with a one-time guard so startup runs only once.
startup_done = False

@app.before_request
def _ensure_startup():
    """Run initialization tasks once before handling the first request."""
    global startup_done
    if startup_done:
        return
    try:
        init_db()
    except Exception as e:
        print(f"[!] init_db() failed at startup: {e}")

    try:
        start_udp_server()
    except Exception as e:
        print(f"[!] start_udp_server() failed at startup: {e}")

    startup_done = True

sentinel_core.init(app, socketio, create_security_alert)

# ==========================
# Main
# ==========================
if __name__ == '__main__':
    init_db()
    start_udp_server()
    
    print("\n" + "="*60)
    print("Security Agent Dashboard")
    print("="*60)
    print(f"[UDP] Server: {UDP_IP}:{UDP_PORT}")
    print(f"[WEB] Interface: http://127.0.0.1:5000")
    print("[LOGIN] User: admin (password: ADMIN_PASSWORD, or the random one printed above on first run)")
    if UDP_IP != '127.0.0.1' and not AGENT_TOKEN:
        print("[SECURITY] WARNING: UDP is open to the network but AGENT_TOKEN is not set. Set AGENT_TOKEN in .env.")
    print("="*60 + "\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
