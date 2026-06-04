/**
 * NetworkVision - Dashboard JavaScript
 * =====================================
 * Real-time dashboard updates: stat cards, mini traffic chart,
 * protocol distribution chart, AI status, and recent alerts.
 * Auto-refreshes every 3 seconds.
 */

// ============================================================
// CHART CONFIGURATION
// ============================================================
const chartColors = {
    primary: '#00d4ff',
    primaryAlpha: 'rgba(0, 212, 255, 0.15)',
    purple: '#7c3aed',
    green: '#10b981',
    yellow: '#f59e0b',
    red: '#ef4444',
    pink: '#ec4899',
    grid: 'rgba(255, 255, 255, 0.05)',
    text: '#8892a0'
};

const chartDefaults = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
        legend: { display: false }
    },
    scales: {
        x: {
            grid: { color: chartColors.grid },
            ticks: { color: chartColors.text, font: { size: 10 } }
        },
        y: {
            grid: { color: chartColors.grid },
            ticks: { color: chartColors.text, font: { size: 10 } },
            beginAtZero: true
        }
    }
};

// ============================================================
// MINI TRAFFIC CHART (Line)
// ============================================================
const miniTrafficCtx = document.getElementById('miniTrafficChart').getContext('2d');
const miniTrafficChart = new Chart(miniTrafficCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [{
            label: 'Packets/sec',
            data: [],
            borderColor: chartColors.primary,
            backgroundColor: chartColors.primaryAlpha,
            borderWidth: 2,
            fill: true,
            tension: 0.4,
            pointRadius: 0,
            pointHoverRadius: 4
        }]
    },
    options: {
        ...chartDefaults,
        plugins: {
            legend: { display: false },
            tooltip: {
                backgroundColor: '#1a1f2e',
                titleColor: '#e8ecf1',
                bodyColor: '#8892a0',
                borderColor: '#2d3548',
                borderWidth: 1
            }
        },
        scales: {
            x: {
                grid: { color: chartColors.grid },
                ticks: { color: chartColors.text, font: { size: 9 }, maxTicksLimit: 10 }
            },
            y: {
                grid: { color: chartColors.grid },
                ticks: { color: chartColors.text, font: { size: 10 } },
                beginAtZero: true
            }
        }
    }
});

// ============================================================
// PROTOCOL DISTRIBUTION CHART (Doughnut)
// ============================================================
const protocolCtx = document.getElementById('protocolChart').getContext('2d');
const protocolChart = new Chart(protocolCtx, {
    type: 'doughnut',
    data: {
        labels: ['TCP', 'UDP', 'ICMP', 'Other'],
        datasets: [{
            data: [0, 0, 0, 0],
            backgroundColor: [
                chartColors.primary,
                chartColors.purple,
                chartColors.pink,
                chartColors.text
            ],
            borderColor: '#1a1f2e',
            borderWidth: 3,
            hoverBorderColor: '#2d3548'
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '65%',
        plugins: {
            legend: {
                position: 'bottom',
                labels: {
                    color: chartColors.text,
                    padding: 12,
                    font: { size: 11 },
                    usePointStyle: true,
                    pointStyleWidth: 10
                }
            },
            tooltip: {
                backgroundColor: '#1a1f2e',
                titleColor: '#e8ecf1',
                bodyColor: '#8892a0',
                borderColor: '#2d3548',
                borderWidth: 1
            }
        }
    }
});

// ============================================================
// STORED VALUES (for animation)
// ============================================================
let prevStats = {
    total_packets: 0,
    active_connections: 0,
    total_alerts: 0,
    threat_score: 0
};

// ============================================================
// DASHBOARD UPDATE FUNCTION
// ============================================================
async function updateDashboard() {
    try {
        // Fetch dashboard data
        const res = await fetch('/api/dashboard');
        if (!res.ok) return;
        const data = await res.json();

        // ---- Update Stat Cards ----
        const totalPackets = data.total_packets || 0;
        const activeConnections = data.active_connections || 0;
        const totalAlerts = data.total_alerts || 0;
        const unresolvedAlerts = data.unresolved_alerts || 0;
        const threatScore = data.threat_score || 0;
        const pps = data.packets_per_second || 0;

        // Animate values
        animateValue(document.getElementById('statTotalPackets'),
            prevStats.total_packets, totalPackets, 800);
        animateValue(document.getElementById('statActiveConnections'),
            prevStats.active_connections, activeConnections, 600);
        animateValue(document.getElementById('statAlerts'),
            prevStats.total_alerts, totalAlerts, 600);

        document.getElementById('statThreatScore').textContent = Math.round(threatScore);
        document.getElementById('statPPS').querySelector('span').textContent = `${pps.toFixed(1)} pps`;
        document.getElementById('statUniqueIPs').textContent = `${data.unique_ips || 0} unique IPs`;
        document.getElementById('statUnresolved').querySelector('span').textContent =
            `${unresolvedAlerts} unresolved`;

        // Threat meter
        const meterFill = document.getElementById('threatMeterFill');
        meterFill.style.width = `${Math.min(threatScore, 100)}%`;
        meterFill.className = 'threat-meter-fill';
        if (threatScore > 70) meterFill.classList.add('critical');
        else if (threatScore > 50) meterFill.classList.add('high');
        else if (threatScore > 30) meterFill.classList.add('medium');
        else meterFill.classList.add('low');

        prevStats = { total_packets: totalPackets, active_connections: activeConnections,
            total_alerts: totalAlerts, threat_score: threatScore };

        // ---- Update AI Status ----
        const ai = data.ai_status || {};
        updateAIStatus(ai);

        // ---- Update Protocol Chart ----
        const protoDist = data.protocol_distribution || {};
        protocolChart.data.labels = Object.keys(protoDist).length > 0
            ? Object.keys(protoDist)
            : ['No data'];
        protocolChart.data.datasets[0].data = Object.keys(protoDist).length > 0
            ? Object.values(protoDist)
            : [1];
        const protoColors = [];
        const colorMap = { 'TCP': chartColors.primary, 'UDP': chartColors.purple,
            'ICMP': chartColors.pink };
        for (const label of protocolChart.data.labels) {
            protoColors.push(colorMap[label] || chartColors.text);
        }
        protocolChart.data.datasets[0].backgroundColor = protoColors;
        protocolChart.update('none');

        // ---- Update Mini Traffic Chart ----
        const statsHistory = data.stats_history || [];
        const labels = statsHistory.map((s, i) => {
            const t = s.timestamp ? new Date(s.timestamp) : new Date();
            return t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        });
        const ppsData = statsHistory.map(s => s.packets_per_second || 0);

        miniTrafficChart.data.labels = labels.slice(-60);
        miniTrafficChart.data.datasets[0].data = ppsData.slice(-60);
        miniTrafficChart.update('none');

        // ---- Update Recent Alerts ----
        const alerts = data.recent_alerts || [];
        updateRecentAlerts(alerts);

    } catch (e) {
        console.error('Dashboard update error:', e);
    }
}

// ============================================================
// AI STATUS UPDATE
// ============================================================
function updateAIStatus(ai) {
    const card = document.getElementById('aiStatusCard');
    const icon = document.getElementById('aiStatusIcon');
    const text = document.getElementById('aiStatusText');
    const sub = document.getElementById('aiStatusSub');
    const modelStatus = document.getElementById('aiModelStatus');
    const predictions = document.getElementById('aiPredictions');
    const anomalies = document.getElementById('aiAnomalies');

    const classification = ai.classification || 'Normal';
    const status = ai.status || 'collecting';

    card.className = 'ai-status';
    if (classification === 'Malicious') {
        card.classList.add('malicious');
        icon.className = 'fas fa-skull-crossbones';
        text.textContent = 'Malicious Activity';
        text.style.color = '#ef4444';
        sub.textContent = `Threat score: ${(ai.threat_score || 0).toFixed(1)}`;
    } else if (classification === 'Suspicious') {
        card.classList.add('suspicious');
        icon.className = 'fas fa-exclamation-triangle';
        text.textContent = 'Suspicious Activity';
        text.style.color = '#f59e0b';
        sub.textContent = `Threat score: ${(ai.threat_score || 0).toFixed(1)}`;
    } else {
        card.classList.add('normal');
        icon.className = 'fas fa-check-circle';
        text.textContent = 'Normal';
        text.style.color = '#10b981';
        sub.textContent = 'System operating normally';
    }

    modelStatus.textContent = status === 'active' ? 'Active' :
        status === 'collecting' ? 'Collecting Data' : status;
    modelStatus.style.color = status === 'active' ? '#10b981' : '#f59e0b';
    predictions.textContent = (ai.predictions_made || 0).toLocaleString();
    anomalies.textContent = (ai.anomalies_detected || 0).toLocaleString();
}

// ============================================================
// RECENT ALERTS TABLE
// ============================================================
function updateRecentAlerts(alerts) {
    const body = document.getElementById('recentAlertsBody');

    if (!alerts || alerts.length === 0) {
        body.innerHTML = `
            <tr>
                <td colspan="4" style="text-align:center;padding:30px;color:var(--text-muted);">
                    <i class="fas fa-check-circle" style="font-size:24px;opacity:0.3;"></i>
                    <p style="margin-top:8px;">No alerts yet</p>
                </td>
            </tr>`;
        return;
    }

    body.innerHTML = alerts.slice(0, 10).map(alert => `
        <tr>
            <td style="font-size:11px;color:var(--text-secondary);">${formatTime(alert.timestamp)}</td>
            <td><span class="badge badge-${(alert.alert_type || '').toLowerCase().replace(/_/g,'-')}"
                style="font-size:10px;">${(alert.alert_type || '').replace(/_/g, ' ')}</span></td>
            <td>${severityBadge(alert.severity)}</td>
            <td style="font-family:'JetBrains Mono',monospace;">${alert.source_ip || '-'}</td>
        </tr>
    `).join('');
}

// ============================================================
// RETRAIN AI CONTROL
// ============================================================
const btnRetrainAI = document.getElementById('btnRetrainAI');
const aiRetrainStatus = document.getElementById('aiRetrainStatus');

if (btnRetrainAI) {
    btnRetrainAI.addEventListener('click', async () => {
        btnRetrainAI.disabled = true;
        btnRetrainAI.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Retraining...';
        aiRetrainStatus.style.display = 'block';
        aiRetrainStatus.style.color = '#f59e0b';
        aiRetrainStatus.textContent = 'Aggregating database logs and retraining...';

        try {
            const res = await fetch('/api/ai/retrain', { method: 'POST' });
            const data = await res.json();

            if (res.ok && data.success) {
                aiRetrainStatus.style.color = '#10b981';
                aiRetrainStatus.textContent = 'Retraining initiated successfully! Check logs for progress.';
                setTimeout(() => {
                    btnRetrainAI.disabled = false;
                    btnRetrainAI.innerHTML = '<i class="fas fa-sync-alt"></i> Retrain AI on Live Traffic';
                    aiRetrainStatus.style.display = 'none';
                }, 4000);
            } else {
                aiRetrainStatus.style.color = '#ef4444';
                aiRetrainStatus.textContent = `Error: ${data.error || 'Failed to start retraining'}`;
                btnRetrainAI.disabled = false;
                btnRetrainAI.innerHTML = '<i class="fas fa-sync-alt"></i> Retrain AI on Live Traffic';
            }
        } catch (e) {
            aiRetrainStatus.style.color = '#ef4444';
            aiRetrainStatus.textContent = 'Network error occurred.';
            btnRetrainAI.disabled = false;
            btnRetrainAI.innerHTML = '<i class="fas fa-sync-alt"></i> Retrain AI on Live Traffic';
        }
    });
}

// ============================================================
// AUTO-REFRESH
// ============================================================
updateDashboard();
setInterval(updateDashboard, 3000);
