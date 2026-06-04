/**
 * NetworkVision - Live Traffic JavaScript
 * =========================================
 * Fetches and displays real-time packet data with auto-scroll,
 * protocol filtering, IP search, and color-coded rows.
 */

let trafficData = [];
let packetCounter = 0;
let currentFilter = { protocol: '', ip: '' };

// ============================================================
// FETCH & RENDER TRAFFIC
// ============================================================
async function fetchTraffic() {
    try {
        let url = '/api/traffic?limit=100';
        if (currentFilter.protocol) {
            url += `&protocol=${currentFilter.protocol}`;
        }
        if (currentFilter.ip) {
            url += `&src_ip=${encodeURIComponent(currentFilter.ip)}`;
        }

        const res = await fetch(url);
        if (!res.ok) return;
        const data = await res.json();

        if (data.packets && data.packets.length > 0) {
            renderTraffic(data.packets);
            packetCounter = data.total_count || data.packets.length;
            document.getElementById('packetCountLabel').textContent =
                `${packetCounter.toLocaleString()} packets`;
        }
    } catch (e) {
        console.error('Traffic fetch error:', e);
    }
}

function renderTraffic(packets) {
    const body = document.getElementById('trafficBody');

    if (!packets || packets.length === 0) {
        body.innerHTML = `
            <tr>
                <td colspan="9" class="empty-state" style="padding:60px;">
                    <i class="fas fa-satellite-dish" style="font-size:36px;"></i>
                    <h3>Waiting for traffic...</h3>
                    <p>Start capture to see live network packets</p>
                </td>
            </tr>`;
        return;
    }

    body.innerHTML = packets.map((pkt, i) => {
        const proto = (pkt.protocol || 'OTHER').toUpperCase();
        const rowClass = `row-${proto.toLowerCase()}`;
        const time = pkt.timestamp ? new Date(pkt.timestamp).toLocaleTimeString([], {
            hour: '2-digit', minute: '2-digit', second: '2-digit'
        }) : '-';

        return `
            <tr class="${rowClass}">
                <td style="color:var(--text-muted);">${pkt.id || i + 1}</td>
                <td style="color:var(--text-secondary);font-size:11px;">${time}</td>
                <td>${pkt.src_ip || '-'}</td>
                <td style="color:var(--text-secondary);">${pkt.src_port || '-'}</td>
                <td>${pkt.dst_ip || '-'}</td>
                <td style="color:var(--text-secondary);">${pkt.dst_port || '-'}</td>
                <td>${protocolBadge(proto)}</td>
                <td style="color:var(--text-secondary);">${pkt.packet_size || 0}</td>
                <td style="color:var(--text-muted);font-size:11px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                    ${pkt.info || '-'}
                </td>
            </tr>`;
    }).join('');

    // Auto-scroll
    if (document.getElementById('autoScrollToggle').checked) {
        const wrapper = document.getElementById('trafficTableWrapper');
        wrapper.scrollTop = 0; // Scroll to top since newest packets are first
    }
}

// ============================================================
// FILTERS
// ============================================================
function refreshTraffic() {
    currentFilter.protocol = document.getElementById('filterProtocol').value;
    currentFilter.ip = document.getElementById('filterIP').value.trim();
    fetchTraffic();
}

function handleIPFilter(event) {
    if (event.key === 'Enter') {
        refreshTraffic();
    }
}

// ============================================================
// AUTO-REFRESH
// ============================================================
fetchTraffic();
setInterval(fetchTraffic, 2000);
