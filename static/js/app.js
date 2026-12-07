/**
 * REWS - Client Application Operations & Process Control Modals
 */

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, (m) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

document.addEventListener('DOMContentLoaded', () => {
    initServiceControls();
    initModalHandlers();
    initAlertSSE();
    initSoundToggle();
    syncUnreadAlertCount();
});

function initServiceControls() {
    const srvBtns = document.querySelectorAll('[data-service-action]');
    srvBtns.forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const action = btn.dataset.serviceAction;
            btn.disabled = true;
            try {
                const resp = await fetch(`/api/service/${action}`, { method: 'POST' });
                const data = await resp.json();
                if (data.status === 'success') {
                    showToast(data.message, 'success');
                    setTimeout(() => window.location.reload(), 1000);
                } else {
                    showToast(data.message, 'error');
                }
            } catch (err) {
                showToast(`Request failed: ${err.message}`, 'error');
            } finally {
                btn.disabled = false;
            }
        });
    });
}

function initModalHandlers() {
    const closeBtns = document.querySelectorAll('.modal-close');
    closeBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const overlay = btn.closest('.modal-overlay');
            if (overlay) overlay.classList.remove('active');
        });
    });
}

async function resumeProcess(pid) {
    if (!confirm(`Are you sure you want to resume process PID ${pid} using SIGCONT?`)) return;
    try {
        const resp = await fetch(`/api/processes/${pid}/resume`, { method: 'POST' });
        const data = await resp.json();
        if (data.status === 'success') {
            showToast(data.message, 'success');
            setTimeout(() => window.location.reload(), 800);
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast(err.message, 'error');
    }
}

async function terminateProcess(pid) {
    const confirmed = confirm(
        `WARNING: You are about to forcefully terminate process PID ${pid} using SIGKILL.\n\n` +
        `This will immediately stop process execution.\n` +
        `Proceed only if you have confirmed malicious activity.`
    );
    if (!confirmed) return;

    try {
        const resp = await fetch(`/api/processes/${pid}/terminate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ confirmed: true })
        });
        const data = await resp.json();
        if (data.status === 'success') {
            showToast(data.message, 'success');
            setTimeout(() => window.location.reload(), 800);
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast(err.message, 'error');
    }
}

async function whitelistProcess(pid) {
    if (!confirm(`Add executable of process PID ${pid} to trusted whitelist?`)) return;
    try {
        const resp = await fetch(`/api/processes/${pid}/whitelist`, { method: 'POST' });
        const data = await resp.json();
        if (data.status === 'success') {
            showToast(data.message, 'success');
            setTimeout(() => window.location.reload(), 800);
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast(err.message, 'error');
    }
}

async function updateIncidentStatus(incidentId) {
    const select = document.getElementById(`status-select-${incidentId}`);
    if (!select) return;
    const newStatus = select.value;

    try {
        const resp = await fetch(`/api/incidents/${incidentId}/status`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: newStatus, resolved_by: 'web_analyst' })
        });
        const data = await resp.json();
        if (data.status === 'success') {
            showToast(data.message, 'success');
        } else {
            showToast(data.message, 'error');
        }
    } catch (err) {
        showToast(err.message, 'error');
    }
}

function showToast(message, type = 'info') {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.style.position = 'fixed';
        container.style.bottom = '20px';
        container.style.right = '20px';
        container.style.zIndex = '9999';
        container.style.display = 'flex';
        container.style.flexDirection = 'column';
        container.style.gap = '8px';
        document.body.appendChild(container);
    }

    const toast = document.createElement('div');
    toast.style.padding = '10px 16px';
    toast.style.borderRadius = '6px';
    toast.style.fontSize = '12px';
    toast.style.fontWeight = '500';
    toast.style.color = '#fff';
    toast.style.boxShadow = '0 4px 12px rgba(0,0,0,0.4)';
    toast.style.backgroundColor = type === 'success' ? '#238636' : (type === 'error' ? '#da3633' : '#1f6feb');
    toast.innerText = message;

    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 3500);
}

// ---------------- Real-Time Alert Stream & Notification Center ----------------
let currentActiveAlertId = null;
let soundEnabled = localStorage.getItem('rews_sound_enabled') !== 'false';

function initSoundToggle() {
    const btn = document.getElementById('sound-toggle-btn');
    if (!btn) return;

    function updateBtn() {
        btn.innerText = soundEnabled ? 'Audio: ON' : 'Audio: OFF';
        btn.style.color = soundEnabled ? 'var(--accent-blue)' : 'var(--text-muted)';
    }

    btn.addEventListener('click', () => {
        soundEnabled = !soundEnabled;
        localStorage.setItem('rews_sound_enabled', soundEnabled);
        updateBtn();
        if (soundEnabled) playAlertSound(440, 0.1);
    });

    updateBtn();
}

function playAlertSound(freq = 880, duration = 0.25) {
    if (!soundEnabled) return;
    try {
        const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();

        osc.type = 'sawtooth';
        osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(freq * 0.75, audioCtx.currentTime + duration);

        gain.gain.setValueAtTime(0.15, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + duration);

        osc.connect(gain);
        gain.connect(audioCtx.destination);

        osc.start();
        osc.stop(audioCtx.currentTime + duration);
    } catch (e) {
        // AudioContext may be restricted by autoplay policy before user gesture
    }
}

function initAlertSSE() {
    if (!window.EventSource) return;

    const alertSource = new EventSource('/api/alerts/stream');

    alertSource.addEventListener('alert', (e) => {
        try {
            const alert = JSON.parse(e.data);
            handleIncomingAlert(alert);
        } catch (err) {
            console.error('Failed to parse SSE alert:', err);
        }
    });

    alertSource.onmessage = (e) => {
        if (!e.data || e.data.startsWith(':')) return;
        try {
            const data = JSON.parse(e.data);
            if (data.alert_id) handleIncomingAlert(data);
        } catch (err) {}
    };

    alertSource.onerror = () => {
        // Reconnection is automatic in EventSource
    };

    // Connect acknowledge button in banner
    const ackBtn = document.getElementById('banner-ack-btn');
    if (ackBtn) {
        ackBtn.addEventListener('click', () => {
            if (currentActiveAlertId) {
                acknowledgeAlert(currentActiveAlertId);
            }
        });
    }
}

function handleIncomingAlert(alert) {
    // 1. Play alert chime
    if (alert.severity === 'CRITICAL' || alert.severity === 'HIGH') {
        playAlertSound(880, 0.35);
        setTimeout(() => playAlertSound(660, 0.35), 180);
    } else {
        playAlertSound(550, 0.2);
    }

    // 2. Update navigation badge
    incrementUnreadBadge();

    // 3. Show prominent toast
    const toastType = alert.severity === 'CRITICAL' ? 'error' : (alert.severity === 'HIGH' ? 'error' : 'info');
    showToast(`[${alert.severity}] ${alert.threat_label || 'Threat Alert'}: PID ${alert.pid || 'N/A'} (${alert.process_name || 'System'})`, toastType);

    // 4. Update Critical Alert Banner if Critical or High
    if (alert.severity === 'CRITICAL' || alert.severity === 'HIGH') {
        currentActiveAlertId = alert.alert_id;
        const banner = document.getElementById('critical-alert-banner');
        const titleEl = document.getElementById('banner-threat-title');
        const detailEl = document.getElementById('banner-threat-detail');

        if (banner && titleEl && detailEl) {
            titleEl.innerText = `${alert.severity} ALERT: ${alert.threat_label || 'SECURITY THREAT'} (${alert.alert_id})`;
            const actionText = alert.response_result || alert.response_attempted || 'Awaiting analyst review';
            detailEl.innerText = `Process PID ${alert.pid || 'N/A'} (${alert.process_name || 'unknown'}) | Risk: ${alert.risk_score}/100 | Action: ${actionText}`;
            
            const inspectLink = document.getElementById('banner-inspect-link');
            if (inspectLink && alert.pid) {
                inspectLink.href = `/incidents?inspect=INC-${alert.pid}`;
            }

            banner.style.display = 'flex';
        }
    }
}

async function acknowledgeAlert(alertId) {
    try {
        const resp = await fetch(`/api/alerts/${alertId}/acknowledge`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user: 'analyst_ui' })
        });
        const res = await resp.json();
        if (res.status === 'success') {
            showToast(`Alert ${alertId} acknowledged.`, 'success');
            const banner = document.getElementById('critical-alert-banner');
            if (banner) banner.style.display = 'none';
            syncUnreadAlertCount();
        } else {
            showToast(res.message || 'Failed to acknowledge alert.', 'error');
        }
    } catch (e) {
        showToast('Acknowledgment failed: ' + e.message, 'error');
    }
}

async function syncUnreadAlertCount() {
    try {
        const resp = await fetch('/api/alerts/unacknowledged-count');
        const res = await resp.json();
        if (res.status === 'success') {
            const badge = document.getElementById('nav-unack-badge');
            if (badge) {
                const count = res.count || 0;
                badge.innerText = count;
                badge.style.display = count > 0 ? 'inline-block' : 'none';
            }
        }
    } catch (e) {}
}

function incrementUnreadBadge() {
    const badge = document.getElementById('nav-unack-badge');
    if (badge) {
        let count = parseInt(badge.innerText, 10) || 0;
        count += 1;
        badge.innerText = count;
        badge.style.display = 'inline-block';
    }
}

