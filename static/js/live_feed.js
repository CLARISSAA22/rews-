/**
 * REWS - Real-Time Server-Sent Events (SSE) Live Feed Connector
 */

let eventSource = null;

function initLiveFeed() {
    const tableBody = document.getElementById('live-events-tbody');
    const statusDot = document.getElementById('sse-status-dot');
    const statusText = document.getElementById('sse-status-text');

    if (!tableBody) return;

    if (window.EventSource) {
        eventSource = new EventSource('/api/events/stream');

        eventSource.onopen = () => {
            if (statusDot) statusDot.style.backgroundColor = '#3fb950';
            if (statusText) statusText.innerText = 'Connected (Live)';
        };

        eventSource.onmessage = (e) => {
            if (!e.data || e.data.startsWith(':')) return;
            try {
                const event = JSON.parse(e.data);
                if (event.error) return;
                prependEventRow(tableBody, event);
            } catch (err) {
                console.error('Failed to parse SSE payload:', err);
            }
        };

        eventSource.onerror = () => {
            if (statusDot) statusDot.style.backgroundColor = '#f85149';
            if (statusText) statusText.innerText = 'Disconnected (Retrying...)';
        };
    } else {
        if (statusText) statusText.innerText = 'SSE Unsupported (Polling)';
        setInterval(pollLatestEvents, 3000);
    }
}

function prependEventRow(tbody, ev) {
    // Remove empty placeholder row if present
    const emptyRow = document.getElementById('no-events-row');
    if (emptyRow) emptyRow.remove();

    const row = document.createElement('tr');
    row.style.animation = 'highlightRow 1.2s ease-out';

    const timeStr = new Date(ev.timestamp * 1000).toLocaleTimeString();
    const entropyDisplay = ev.entropy !== null ? ev.entropy.toFixed(2) : '—';
    const deltaDisplay = ev.entropy_delta !== null ? (ev.entropy_delta > 0 ? `+${ev.entropy_delta.toFixed(2)}` : ev.entropy_delta.toFixed(2)) : '—';
    const deltaColor = (ev.entropy_delta && ev.entropy_delta >= 2.0) ? 'color: #f85149; font-weight: 600;' : '';

    let canaryBadge = '';
    if (ev.is_canary) {
        canaryBadge = ' <span class="badge badge-critical" style="font-size: 10px;">CANARY</span>';
    }

    row.innerHTML = `
        <td class="font-mono">${timeStr}</td>
        <td class="font-mono" title="${escapeHtml(ev.file_path)}">${escapeHtml(truncatePath(ev.file_path))}${canaryBadge}</td>
        <td><span class="badge" style="background:#21262d; border:1px solid #30363d;">${ev.event_type}</span></td>
        <td class="font-mono">${ev.pid ? `PID ${ev.pid} (${escapeHtml(ev.process_name || 'unk')})` : '<span style="color:#8b949e">Unattributed</span>'}</td>
        <td class="font-mono">${entropyDisplay}</td>
        <td class="font-mono" style="${deltaColor}">${deltaDisplay}</td>
        <td><span class="badge badge-normal">${ev.status}</span></td>
    `;

    tbody.insertBefore(row, tbody.firstChild);

    // Keep max 100 visible rows
    while (tbody.children.length > 100) {
        tbody.removeChild(tbody.lastChild);
    }
}

function truncatePath(path, maxLen = 45) {
    if (!path || path.length <= maxLen) return path;
    const parts = path.split('/');
    if (parts.length <= 3) return '...' + path.slice(-maxLen);
    return '.../' + parts.slice(-2).join('/');
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>"']/g, (m) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

document.addEventListener('DOMContentLoaded', initLiveFeed);
