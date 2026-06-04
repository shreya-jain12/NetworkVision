/**
 * NetworkVision - Analytics JavaScript
 * =======================================
 * Chart.js visualizations: traffic over time, protocol distribution,
 * top source IPs, top destination ports, and attack detection trends.
 */

const analyticsColors = {
    primary: '#00d4ff',
    primaryAlpha: 'rgba(0, 212, 255, 0.2)',
    purple: '#7c3aed',
    green: '#10b981',
    yellow: '#f59e0b',
    red: '#ef4444',
    pink: '#ec4899',
    orange: '#fb923c',
    grid: 'rgba(255, 255, 255, 0.05)',
    text: '#8892a0'
};

const defaultTooltip = {
    backgroundColor: '#1a1f2e',
    titleColor: '#e8ecf1',
    bodyColor: '#8892a0',
    borderColor: '#2d3548',
    borderWidth: 1,
    padding: 10,
    cornerRadius: 8
};

// ============================================================
// TRAFFIC OVER TIME (Line Chart)
// ============================================================
const trafficTimeCtx = document.getElementById('trafficTimeChart').getContext('2d');
const trafficTimeChart = new Chart(trafficTimeCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [
            {
                label: 'Packets/sec',
                data: [],
                borderColor: analyticsColors.primary,
                backgroundColor: analyticsColors.primaryAlpha,
                borderWidth: 2,
                fill: true,
                tension: 0.4,
                pointRadius: 1,
                pointHoverRadius: 5
            },
            {
                label: 'Bytes/sec',
                data: [],
                borderColor: analyticsColors.purple,
                backgroundColor: 'rgba(124, 58, 237, 0.1)',
                borderWidth: 2,
                fill: false,
                tension: 0.4,
                pointRadius: 1,
                pointHoverRadius: 5,
                yAxisID: 'y1'
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { intersect: false, mode: 'index' },
        plugins: {
            legend: {
                labels: { color: analyticsColors.text, usePointStyle: true, pointStyleWidth: 10, font: { size: 11 } }
            },
            tooltip: defaultTooltip
        },
        scales: {
            x: {
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 9 }, maxTicksLimit: 12 }
            },
            y: {
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 10 } },
                beginAtZero: true,
                title: { display: true, text: 'Packets/sec', color: analyticsColors.text, font: { size: 10 } }
            },
            y1: {
                position: 'right',
                grid: { drawOnChartArea: false },
                ticks: { color: analyticsColors.text, font: { size: 10 } },
                beginAtZero: true,
                title: { display: true, text: 'Bytes/sec', color: analyticsColors.text, font: { size: 10 } }
            }
        }
    }
});

// ============================================================
// PROTOCOL DISTRIBUTION (Doughnut)
// ============================================================
const protoPieCtx = document.getElementById('protocolPieChart').getContext('2d');
const protocolPieChart = new Chart(protoPieCtx, {
    type: 'doughnut',
    data: {
        labels: ['TCP', 'UDP', 'ICMP'],
        datasets: [{
            data: [0, 0, 0],
            backgroundColor: [analyticsColors.primary, analyticsColors.purple, analyticsColors.pink],
            borderColor: '#1a1f2e',
            borderWidth: 3
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '60%',
        plugins: {
            legend: {
                position: 'bottom',
                labels: { color: analyticsColors.text, usePointStyle: true, padding: 12, font: { size: 11 } }
            },
            tooltip: defaultTooltip
        }
    }
});

// ============================================================
// TOP SOURCE IPs (Horizontal Bar)
// ============================================================
const topIPsCtx = document.getElementById('topIPsChart').getContext('2d');
const topIPsChart = new Chart(topIPsCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [{
            label: 'Packet Count',
            data: [],
            backgroundColor: `rgba(0, 212, 255, 0.6)`,
            borderColor: analyticsColors.primary,
            borderWidth: 1,
            borderRadius: 4,
            barThickness: 18
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: {
            legend: { display: false },
            tooltip: defaultTooltip
        },
        scales: {
            x: {
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 10 } },
                beginAtZero: true
            },
            y: {
                grid: { display: false },
                ticks: { color: analyticsColors.text, font: { size: 11, family: "'JetBrains Mono', monospace" } }
            }
        }
    }
});

// ============================================================
// TOP DESTINATION PORTS (Horizontal Bar)
// ============================================================
const topPortsCtx = document.getElementById('topPortsChart').getContext('2d');
const topPortsChart = new Chart(topPortsCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [{
            label: 'Packet Count',
            data: [],
            backgroundColor: 'rgba(124, 58, 237, 0.6)',
            borderColor: analyticsColors.purple,
            borderWidth: 1,
            borderRadius: 4,
            barThickness: 18
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: {
            legend: { display: false },
            tooltip: defaultTooltip
        },
        scales: {
            x: {
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 10 } },
                beginAtZero: true
            },
            y: {
                grid: { display: false },
                ticks: { color: analyticsColors.text, font: { size: 11, family: "'JetBrains Mono', monospace" } }
            }
        }
    }
});

// ============================================================
// ATTACK TRENDS (Stacked Bar)
// ============================================================
const attackCtx = document.getElementById('attackTrendsChart').getContext('2d');
const attackTrendsChart = new Chart(attackCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [
            {
                label: 'Port Scan',
                data: [],
                backgroundColor: analyticsColors.orange,
                borderRadius: 3,
                barPercentage: 0.6
            },
            {
                label: 'Brute Force',
                data: [],
                backgroundColor: analyticsColors.red,
                borderRadius: 3,
                barPercentage: 0.6
            },
            {
                label: 'AI Anomaly',
                data: [],
                backgroundColor: analyticsColors.purple,
                borderRadius: 3,
                barPercentage: 0.6
            },
            {
                label: 'Suspicious',
                data: [],
                backgroundColor: analyticsColors.yellow,
                borderRadius: 3,
                barPercentage: 0.6
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: { color: analyticsColors.text, usePointStyle: true, pointStyleWidth: 10, font: { size: 11 } }
            },
            tooltip: { ...defaultTooltip, mode: 'index' }
        },
        scales: {
            x: {
                stacked: true,
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 10 } }
            },
            y: {
                stacked: true,
                grid: { color: analyticsColors.grid },
                ticks: { color: analyticsColors.text, font: { size: 10 }, stepSize: 1 },
                beginAtZero: true
            }
        }
    }
});

// ============================================================
// DATA FETCHING
// ============================================================
async function updateAnalytics() {
    try {
        // Fetch traffic stats
        const statsRes = await fetch('/api/traffic/stats');
        if (statsRes.ok) {
            const statsData = await statsRes.json();

            // Traffic over time
            const history = statsData.history || [];
            const timeLabels = history.map(s => {
                const t = s.timestamp ? new Date(s.timestamp) : new Date();
                return t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            });
            trafficTimeChart.data.labels = timeLabels;
            trafficTimeChart.data.datasets[0].data = history.map(s => s.packets_per_second || 0);
            trafficTimeChart.data.datasets[1].data = history.map(s => (s.bytes_per_second || s.total_bytes || 0) / 100);
            trafficTimeChart.update('none');

            // Protocol distribution
            const protoDist = statsData.protocol_distribution || {};
            protocolPieChart.data.labels = Object.keys(protoDist).length > 0 ? Object.keys(protoDist) : ['No data'];
            protocolPieChart.data.datasets[0].data = Object.keys(protoDist).length > 0 ? Object.values(protoDist) : [1];
            const pc = [];
            const cm = { 'TCP': analyticsColors.primary, 'UDP': analyticsColors.purple, 'ICMP': analyticsColors.pink };
            for (const l of protocolPieChart.data.labels) { pc.push(cm[l] || analyticsColors.text); }
            protocolPieChart.data.datasets[0].backgroundColor = pc;
            protocolPieChart.update('none');

            // Top source IPs
            const topIPs = statsData.top_source_ips || [];
            topIPsChart.data.labels = topIPs.map(i => i.ip || i[0]);
            topIPsChart.data.datasets[0].data = topIPs.map(i => i.count || i[1]);
            topIPsChart.update('none');

            // Top destination ports
            const topPorts = statsData.top_dest_ports || [];
            topPortsChart.data.labels = topPorts.map(p => `Port ${p.port || p[0]}`);
            topPortsChart.data.datasets[0].data = topPorts.map(p => p.count || p[1]);
            topPortsChart.update('none');
        }

        // Fetch alert trends
        const alertsRes = await fetch('/api/alerts?limit=100');
        if (alertsRes.ok) {
            const alertsData = await alertsRes.json();
            updateAttackTrends(alertsData.alerts || []);
        }

    } catch (e) {
        console.error('Analytics update error:', e);
    }
}

function updateAttackTrends(alerts) {
    // Group alerts by hour
    const hourBuckets = {};
    const types = ['PORT_SCAN', 'BRUTE_FORCE', 'AI_ANOMALY', 'SUSPICIOUS_ACTIVITY'];

    alerts.forEach(alert => {
        if (!alert.timestamp) return;
        const d = new Date(alert.timestamp);
        const hourKey = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

        if (!hourBuckets[hourKey]) {
            hourBuckets[hourKey] = {};
            types.forEach(t => hourBuckets[hourKey][t] = 0);
        }
        if (types.includes(alert.alert_type)) {
            hourBuckets[hourKey][alert.alert_type]++;
        }
    });

    const labels = Object.keys(hourBuckets).slice(-12);
    attackTrendsChart.data.labels = labels;
    attackTrendsChart.data.datasets[0].data = labels.map(l => hourBuckets[l]?.PORT_SCAN || 0);
    attackTrendsChart.data.datasets[1].data = labels.map(l => hourBuckets[l]?.BRUTE_FORCE || 0);
    attackTrendsChart.data.datasets[2].data = labels.map(l => hourBuckets[l]?.AI_ANOMALY || 0);
    attackTrendsChart.data.datasets[3].data = labels.map(l => hourBuckets[l]?.SUSPICIOUS_ACTIVITY || 0);
    attackTrendsChart.update('none');
}

// ============================================================
// AUTO-REFRESH
// ============================================================
updateAnalytics();
setInterval(updateAnalytics, 5000);
