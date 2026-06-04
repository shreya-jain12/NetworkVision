/**
 * NetworkVision - Reports JavaScript
 * =====================================
 * Report generation trigger, report listing, and download handling.
 */

// ============================================================
// GENERATE REPORT
// ============================================================
async function generateReport() {
    const btn = document.getElementById('btnGenerate');
    const status = document.getElementById('generateStatus');

    btn.disabled = true;
    btn.innerHTML = '<div class="spinner" style="width:14px;height:14px;border-width:2px;"></div> Generating...';
    status.style.display = 'block';

    try {
        const res = await fetch('/api/reports/generate', { method: 'POST' });
        const data = await res.json();

        if (res.ok && data.files) {
            // Refresh report list
            fetchReports();
            status.innerHTML = `
                <div style="display:flex;align-items:center;gap:12px;color:var(--accent-success);">
                    <i class="fas fa-check-circle" style="font-size:20px;"></i>
                    <span>Report generated successfully! (${data.files.length} files)</span>
                </div>
            `;
        } else {
            status.innerHTML = `
                <div style="display:flex;align-items:center;gap:12px;color:var(--accent-danger);">
                    <i class="fas fa-times-circle" style="font-size:20px;"></i>
                    <span>Failed to generate report</span>
                </div>
            `;
        }
    } catch (e) {
        console.error('Report generation error:', e);
        status.innerHTML = `
            <div style="display:flex;align-items:center;gap:12px;color:var(--accent-danger);">
                <i class="fas fa-exclamation-triangle" style="font-size:20px;"></i>
                <span>Error generating report: ${e.message}</span>
            </div>
        `;
    }

    btn.disabled = false;
    btn.innerHTML = '<i class="fas fa-file-pdf"></i> Generate Report';

    // Hide status after 5 seconds
    setTimeout(() => { status.style.display = 'none'; }, 5000);
}

// ============================================================
// FETCH REPORTS LIST
// ============================================================
async function fetchReports() {
    try {
        const res = await fetch('/api/reports');
        if (!res.ok) return;
        const data = await res.json();

        renderReports(data.reports || []);
    } catch (e) {
        console.error('Reports fetch error:', e);
    }
}

function renderReports(reports) {
    const container = document.getElementById('reportsList');

    if (!reports || reports.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-file-circle-plus"></i>
                <h3>No reports yet</h3>
                <p>Click "Generate Report" to create your first security report</p>
            </div>
        `;
        return;
    }

    container.innerHTML = reports.map(report => {
        const icon = report.type === 'PDF' ? 'fa-file-pdf' : 'fa-file-csv';
        const iconClass = report.type === 'PDF' ? 'pdf' : 'csv';
        const date = report.modified ? new Date(report.modified).toLocaleString([], {
            year: 'numeric', month: 'short', day: 'numeric',
            hour: '2-digit', minute: '2-digit'
        }) : '';

        return `
            <div class="report-item">
                <div class="report-item-info">
                    <div class="report-item-icon ${iconClass}">
                        <i class="fas ${icon}"></i>
                    </div>
                    <div>
                        <div class="report-item-name">${report.filename}</div>
                        <div class="report-item-meta">${date} • ${report.size_formatted || ''}</div>
                    </div>
                </div>
                <a href="/api/reports/${report.filename}" class="btn-cyber btn-cyber-primary btn-sm"
                   download="${report.filename}">
                    <i class="fas fa-download"></i> Download
                </a>
            </div>
        `;
    }).join('');
}

// ============================================================
// INIT
// ============================================================
fetchReports();
