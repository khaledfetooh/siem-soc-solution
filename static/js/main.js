// Sentinel SOC — Main JS

let lastAlertCount = 0;
let refreshTimer = 5;
let countdownInterval = null;

document.addEventListener('DOMContentLoaded', function() {
    initSidebar();
    initTheme();
    initAlerts();
    initLiveUpdates();
    initSocket();
});

// ---- Live push (Socket.IO) ----
let sentinelSocket = null;
function initSocket() {
    if (typeof io === 'undefined' || !document.getElementById('liveIndicator')) return;
    sentinelSocket = io({ transports: ['websocket', 'polling'] });
    window.sentinelSocket = sentinelSocket;
    const ind = document.getElementById('liveIndicator');
    const setState = (on) => { ind.classList.toggle('offline', !on); ind.innerHTML = '<span class="live-dot"></span> ' + (on ? 'LIVE' : 'OFFLINE'); };
    sentinelSocket.on('connect', () => setState(true));
    sentinelSocket.on('disconnect', () => setState(false));
    sentinelSocket.on('alert', (a) => {
        window._wsToastAt = Date.now();
        const tc = document.getElementById('toastContainer');
        while (tc && tc.children.length >= 3) tc.firstChild.remove();
        showToast(a.title, a.description, a.severity);
        playAlertSound();
        pollAlerts();
        document.dispatchEvent(new CustomEvent('sentinel:alert', { detail: a }));
    });
    sentinelSocket.on('block', (b) => {
        if (b.ip && b.source === 'auto') showToast('IP blocked automatically', b.ip + ' - ' + (b.reason || ''), 'critical');
        document.dispatchEvent(new CustomEvent('sentinel:block', { detail: b }));
    });
    sentinelSocket.on('ai_detection', (d) => document.dispatchEvent(new CustomEvent('sentinel:ai', { detail: d })));
    sentinelSocket.on('traffic', (t) => {
        const sp = document.getElementById('statusPackets');
        if (sp) sp.textContent = 'Live events: ' + t.events + ' | AI scored: ' + t.ai_scored;
        document.dispatchEvent(new CustomEvent('sentinel:traffic', { detail: t }));
    });
}

function initSidebar() {
    const sidebarToggle = document.getElementById('sidebarToggle');
    const sidebar = document.getElementById('sidebar');
    if (sidebarToggle && sidebar) {
        sidebarToggle.addEventListener('click', () => sidebar.classList.toggle('show'));
        document.addEventListener('click', function(event) {
            if (window.innerWidth <= 992 && sidebar.classList.contains('show')) {
                if (!sidebar.contains(event.target) && !sidebarToggle.contains(event.target)) {
                    sidebar.classList.remove('show');
                }
            }
        });
    }
}

function initTheme() {
    const toggle = document.getElementById('themeToggle');
    const icon = document.getElementById('themeIcon');
    if (!toggle) return;

    const saved = localStorage.getItem('theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    updateThemeIcon(icon, saved);

    toggle.addEventListener('click', () => {
        const current = document.documentElement.getAttribute('data-theme');
        const next = current === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('theme', next);
        updateThemeIcon(icon, next);
        if (window.refreshCharts) window.refreshCharts();
    });
}

function updateThemeIcon(icon, theme) {
    if (!icon) return;
    icon.className = theme === 'dark' ? 'bi bi-sun' : 'bi bi-moon-stars';
}

function initAlerts() {
    const bell = document.getElementById('alertBell');
    const dropdown = document.getElementById('alertDropdown');
    const ackAll = document.getElementById('ackAllBtn');
    if (!bell) return;

    bell.addEventListener('click', (e) => {
        e.stopPropagation();
        dropdown.classList.toggle('show');
        loadAlertDropdown();
    });

    document.addEventListener('click', () => dropdown.classList.remove('show'));

    if (ackAll) {
        ackAll.addEventListener('click', (e) => {
            e.stopPropagation();
            fetch('/api/security/alerts/acknowledge-all', { method: 'POST' })
                .then(() => { loadAlertDropdown(); pollAlerts(); });
        });
    }

    pollAlerts();
    setInterval(pollAlerts, 5000);
}

function pollAlerts() {
    fetch('/api/security/alerts?unacknowledged=1')
        .then(r => r.json())
        .then(data => {
            const badge = document.getElementById('alertBadge');
            const count = data.unacknowledged || 0;
            if (badge) {
                badge.textContent = count;
                badge.style.display = count > 0 ? 'flex' : 'none';
            }
            if (count > lastAlertCount && lastAlertCount > 0 && !(window._wsToastAt && Date.now() - window._wsToastAt < 8000)) {
                const newest = data.alerts[0];
                if (newest) showToast(newest.title, newest.description, newest.severity);
                playAlertSound();
            }
            lastAlertCount = count;
        })
        .catch(() => {});
}

function loadAlertDropdown() {
    fetch('/api/security/alerts?unacknowledged=1')
        .then(r => r.json())
        .then(data => {
            const list = document.getElementById('alertDropdownList');
            if (!list) return;
            if (!data.alerts.length) {
                list.innerHTML = '<p class="text-muted text-center p-3 mb-0"><i class="bi bi-check-circle"></i> No new alerts</p>';
                return;
            }
            list.innerHTML = data.alerts.slice(0, 8).map(a => `
                <div class="alert-item sev-${a.severity}" onclick="ackAlert(${a.id})">
                    <div class="alert-icon ${a.severity}">
                        <i class="bi bi-exclamation-triangle"></i>
                    </div>
                    <div class="alert-content">
                        <div class="alert-title">${escHtml(a.title)}</div>
                        <div class="alert-desc">${escHtml(a.description || '')}</div>
                        <div class="alert-time">${formatTime(a.timestamp)}</div>
                    </div>
                </div>
            `).join('');
        });
}

function ackAlert(id) {
    fetch(`/api/security/alerts/${id}/acknowledge`, { method: 'POST' })
        .then(() => { loadAlertDropdown(); pollAlerts(); });
}

function showToast(title, message, severity) {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    const toast = document.createElement('div');
    const cls = severity === 'critical' || severity === 'high' ? '' : severity === 'medium' ? 'warning' : 'info';
    toast.className = `security-toast ${cls}`;
    toast.innerHTML = `
        <i class="bi bi-exclamation-triangle-fill" style="color: var(--danger)"></i>
        <div>
            <strong>${escHtml(title)}</strong>
            <p class="mb-0 small text-muted">${escHtml(message || '')}</p>
        </div>
    `;
    container.appendChild(toast);
    setTimeout(() => { toast.style.opacity = '0'; setTimeout(() => toast.remove(), 300); }, 6000);
}

function playAlertSound() {
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.frequency.value = 800;
        gain.gain.value = 0.1;
        osc.start();
        osc.stop(ctx.currentTime + 0.15);
    } catch (e) { /* silent */ }
}

function initLiveUpdates() {
    const statusBar = document.getElementById('statusBar');
    if (!statusBar) return;

    const livePages = ['/dashboard', '/security-scans', '/network-traffic', '/network-statistics'];
    if (!livePages.includes(window.location.pathname)) return;

    countdownInterval = setInterval(() => {
        refreshTimer--;
        const el = document.getElementById('refreshCountdown');
        if (el) el.textContent = refreshTimer;
        if (refreshTimer <= 0) {
            refreshTimer = 5;
            pollQuickStats();
            if (window.onLiveRefresh) window.onLiveRefresh();
        }
    }, 1000);

    pollQuickStats();
}

function pollQuickStats() {
    fetch('/api/stats/quick')
        .then(r => r.json())
        .then(data => {
            const threat = document.getElementById('statusThreat');
            const packets = document.getElementById('statusPackets');
            if (threat) threat.textContent = `Threat Score: ${data.threat_score}/100 (${data.threat_level})`;
            if (packets) packets.textContent = `Packets: ${formatNumber(data.total_packets)}`;
            updateStatCards(data);
        })
        .catch(() => {});
}

function updateStatCards(data) {
    document.querySelectorAll('[data-stat]').forEach(el => {
        const key = el.getAttribute('data-stat');
        if (data[key] !== undefined) {
            el.textContent = formatNumber(data[key]);
        }
    });
}

function getChartColors() {
    const dark = document.documentElement.getAttribute('data-theme') === 'dark';
    return {
        text: dark ? '#9aa6b0' : '#5a6873',
        grid: dark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.07)',
        danger: '#f26a35',
        warning: '#fcb64e',
        success: '#5cc05c',
        accent: '#53a051',
        info: '#4fa8dd',
    };
}

function defaultChartOptions(extra) {
    const c = getChartColors();
    return Object.assign({
        responsive: true,
        maintainAspectRatio: true,
        plugins: { legend: { labels: { color: c.text, font: { family: 'Segoe UI' } } } },
        scales: extra && extra.scales ? {
            x: { ticks: { color: c.text }, grid: { color: c.grid } },
            y: { ticks: { color: c.text }, grid: { color: c.grid }, beginAtZero: true }
        } : undefined
    }, extra || {});
}

function renderThreatGauge(score, level, color) {
    const circle = document.getElementById('threatGaugeFill');
    const scoreEl = document.getElementById('threatScoreValue');
    if (!circle) return;

    const radius = 80;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference - (score / 100) * circumference;
    circle.style.strokeDasharray = circumference;
    circle.style.strokeDashoffset = offset;

    const colors = { success: '#5cc05c', info: '#4fa8dd', warning: '#fcb64e', danger: '#f26a35', critical: '#d41f1f' };
    circle.style.stroke = colors[color] || colors.info;

    if (scoreEl) scoreEl.textContent = score;
}

function formatNumber(num) {
    return (num || 0).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function formatTime(dateString) {
    const date = new Date(dateString);
    return date.toLocaleString('en-GB', { hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short' });
}

function escHtml(str) {
    const d = document.createElement('div');
    d.textContent = str || '';
    return d.innerHTML;
}

function scoreClass(score) {
    if (score >= 80) return 'good';
    if (score >= 60) return 'ok';
    if (score >= 40) return 'warn';
    return 'bad';
}

function heatmapColor(value, max) {
    if (max === 0) return 'rgba(83,160,81,0.05)';
    const intensity = value / max;
    if (intensity > 0.7) return `rgba(242,106,53,${0.3 + intensity * 0.5})`;
    if (intensity > 0.3) return `rgba(252,182,78,${0.2 + intensity * 0.4})`;
    return `rgba(83,160,81,${0.12 + intensity * 0.45})`;
                                                                                    }
