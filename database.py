"""
Database models for the Security Agent Dashboard
"""
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(db.Model):
    """User model for authentication"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='admin')  # admin | analyst | viewer
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class SecurityScan(db.Model):
    """Security scan results from TAP 1"""
    __tablename__ = 'security_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(255))
    os = db.Column(db.String(255))
    architecture = db.Column(db.String(50))
    processor = db.Column(db.String(255))
    primary_ip = db.Column(db.String(50))
    primary_mac = db.Column(db.String(50))
    firewall_status = db.Column(db.String(20))
    smb_status = db.Column(db.String(20))
    total_vulnerabilities = db.Column(db.Integer, default=0)
    asset_data = db.Column(db.Text)  # JSON string of full asset data
    checks_data = db.Column(db.Text)  # JSON string of full checks data
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    vulnerabilities = db.relationship('Vulnerability', backref='security_scan', lazy=True, cascade='all, delete-orphan')
    open_ports = db.relationship('OpenPort', backref='security_scan', lazy=True, cascade='all, delete-orphan')

class Vulnerability(db.Model):
    """Individual vulnerabilities found in scans"""
    __tablename__ = 'vulnerabilities'
    
    id = db.Column(db.Integer, primary_key=True)
    security_scan_id = db.Column(db.Integer, db.ForeignKey('security_scans.id'), nullable=False)
    vuln_type = db.Column(db.String(255))
    severity = db.Column(db.String(20))  # HIGH, MEDIUM, LOW
    description = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class OpenPort(db.Model):
    """Open ports found in security scans"""
    __tablename__ = 'open_ports'
    
    id = db.Column(db.Integer, primary_key=True)
    security_scan_id = db.Column(db.Integer, db.ForeignKey('security_scans.id'), nullable=False)
    port = db.Column(db.Integer)
    service = db.Column(db.String(100))
    description = db.Column(db.Text)
    status = db.Column(db.String(20))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class NetworkPacket(db.Model):
    """Network traffic packets from TAP 2"""
    __tablename__ = 'network_packets'
    
    id = db.Column(db.Integer, primary_key=True)
    packet_number = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    source = db.Column(db.String(100))
    destination = db.Column(db.String(100))
    protocol = db.Column(db.String(20))
    length = db.Column(db.Integer)
    risk_level = db.Column(db.String(20))  # Danger, Medium, Normal
    info = db.Column(db.Text)
    site = db.Column(db.String(255))
    explanation = db.Column(db.Text)
    
    # Statistics
    total_packets = db.Column(db.Integer)
    proto_counts = db.Column(db.Text)  # JSON string
    top_talkers = db.Column(db.Text)  # JSON string

class NetworkStatistics(db.Model):
    """Aggregated network statistics"""
    __tablename__ = 'network_statistics'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    total_packets = db.Column(db.Integer, default=0)
    tcp_packets = db.Column(db.Integer, default=0)
    udp_packets = db.Column(db.Integer, default=0)
    icmp_packets = db.Column(db.Integer, default=0)
    danger_packets = db.Column(db.Integer, default=0)
    medium_risk_packets = db.Column(db.Integer, default=0)
    normal_packets = db.Column(db.Integer, default=0)
    top_source_ips = db.Column(db.Text)  # JSON string
    top_dest_ips = db.Column(db.Text)  # JSON string


class SecurityAlert(db.Model):
    """Real-time security alerts"""
    __tablename__ = 'security_alerts'

    id = db.Column(db.Integer, primary_key=True)
    alert_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # critical, high, medium, low
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    source_ip = db.Column(db.String(100))
    acknowledged = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class CommandLog(db.Model):
    """Remote command execution log"""
    __tablename__ = 'command_logs'

    id = db.Column(db.Integer, primary_key=True)
    command = db.Column(db.Text, nullable=False)
    stdout = db.Column(db.Text)
    stderr = db.Column(db.Text)
    exit_code = db.Column(db.Integer)
    hostname = db.Column(db.String(255))
    username = db.Column(db.String(80))
    vuln_type = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class AttackSimulation(db.Model):
    """Attack lab simulation results"""
    __tablename__ = 'attack_simulations'

    id = db.Column(db.Integer, primary_key=True)
    attack_type = db.Column(db.String(50), nullable=False)
    target = db.Column(db.String(100))
    success = db.Column(db.Boolean, default=False)
    detected = db.Column(db.Boolean, default=False)
    risk_level = db.Column(db.String(20))
    summary = db.Column(db.Text)
    log_output = db.Column(db.Text)
    recommendation = db.Column(db.Text)
    username = db.Column(db.String(80))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
