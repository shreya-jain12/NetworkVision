/**
 * NetworkVision - Alerts JavaScript
 * ====================================
 * Fetches, filters, and displays security alerts with tab switching,
 * severity filtering, resolve actions, and detail modal.
 */

let currentAlertType = '';
let currentSeverity = '';

// ============================================================
// FETCH & RENDER ALERTS
// ============================================================
async function fetchAlerts() {
    try {
        let url = '/api/alerts?limit=100';
        if (currentAlertType) url += `&type=${currentAlertType}`;
        if (currentSeverity) url += `&severity=${currentSeverity}`;

        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();

        renderAlerts(data.alerts || []);
        document.getElementById('alertCountLabel').textContent =
            `${(data.alerts || []).length} alerts`;
    } catch (e) {
        console.error('Alerts fetch error:', e);
    }
}

function renderAlerts(alerts) {
    const body = document.getElementById('alertsBody');

    if (!alerts || alerts.length === 0) {
        body.innerHTML = `
            <tr>
                <td colspan="6" class="empty-state" style="padding:60px;">
                    <i class="fas fa-shield-check" style="font-size:36px;"></i>
                    <h3>No alerts</h3>
                    <p>No matching security alerts found</p>
                </td>
            </tr>`;
        return;
    }

    body.innerHTML = alerts.map(alert => {
        const time = alert.timestamp ? new Date(alert.timestamp).toLocaleString([], {
            month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
        }) : '-';
        const typeLabel = (alert.alert_type || '').replace(/_/g, ' ');
        const resolveBtn = alert.resolved
            ? `<button class="btn-resolve resolved" disabled><i class="fas fa-check"></i> Resolved</button>`
            : `<button class="btn-resolve" onclick="resolveAlert(${alert.id})"><i class="fas fa-check"></i> Resolve</button>`;

        return `
            <tr style="cursor:pointer;" ondblclick="showAlertDetail(${JSON.stringify(alert).replace(/"/g, '&quot;')})">
                <td style="font-size:12px;color:var(--text-secondary);">${time}</td>
                <td><span class="badge badge-${(alert.alert_type || '').toLowerCase().replace(/_/g,'-')}">${typeLabel}</span></td>
                <td>${severityBadge(alert.severity)}</td>
                <td style="font-family:'JetBrains Mono',monospace;font-size:12px;">${alert.source_ip || '-'}</td>
                <td style="font-size:12px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                    ${alert.description || '-'}
                </td>
                <td>${resolveBtn}</td>
            </tr>`;
    }).join('');
}

// ============================================================
// TAB SWITCHING
// ============================================================
function filterAlerts(btn, type) {
    // Update active tab
    document.querySelectorAll('#alertTabs .nav-tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');

    currentAlertType = type;
    fetchAlerts();
}

function refreshAlerts() {
    currentSeverity = document.getElementById('filterSeverity').value;
    fetchAlerts();
}

// ============================================================
// RESOLVE ALERT
// ============================================================
async function resolveAlert(alertId) {
    try {
        const res = await fetch(`/api/alerts/${alertId}/resolve`, { method: 'POST' });
        if (res.ok) {
            fetchAlerts(); // Refresh list
        }
    } catch (e) {
        console.error('Resolve error:', e);
    }
}

// ============================================================
// ALERT DETAIL MODAL
// ============================================================
function showAlertDetail(alert) {
    const body = document.getElementById('alertDetailBody');
    body.innerHTML = `
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:20px;">
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Alert Type</label>
                <div style="margin-top:4px;">${(alert.alert_type || '').replace(/_/g, ' ')}</div>
            </div>
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Severity</label>
                <div style="margin-top:4px;">${severityBadge(alert.severity)}</div>
            </div>
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Source IP</label>
                <div style="margin-top:4px;font-family:'JetBrains Mono',monospace;">${alert.source_ip || 'N/A'}</div>
            </div>
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Destination IP</label>
                <div style="margin-top:4px;font-family:'JetBrains Mono',monospace;">${alert.destination_ip || 'N/A'}</div>
            </div>
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Timestamp</label>
                <div style="margin-top:4px;">${alert.timestamp ? new Date(alert.timestamp).toLocaleString() : 'N/A'}</div>
            </div>
            <div>
                <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Status</label>
                <div style="margin-top:4px;">${alert.resolved ? '<span style="color:#10b981;">Resolved</span>' : '<span style="color:#f59e0b;">Active</span>'}</div>
            </div>
        </div>
        <div style="margin-bottom:16px;">
            <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Description</label>
            <div style="margin-top:4px;padding:12px;background:var(--bg-input);border-radius:8px;">
                ${alert.description || 'N/A'}
            </div>
        </div>
        <div>
            <label style="font-size:11px;text-transform:uppercase;color:var(--text-muted);letter-spacing:1px;">Details</label>
            <div style="margin-top:4px;padding:12px;background:var(--bg-input);border-radius:8px;font-family:'JetBrains Mono',monospace;font-size:12px;word-break:break-all;">
                ${alert.details || 'N/A'}
            </div>
        </div>
    `;

    const modal = new bootstrap.Modal(document.getElementById('alertDetailModal'));
    modal.show();
}

// ============================================================
// AUTO-REFRESH
// ============================================================
fetchAlerts();
setInterval(fetchAlerts, 5000);
