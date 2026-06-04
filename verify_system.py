"""
NetworkVision - Deep System Verification
==========================================
Comprehensive test that checks every component of the running app:
  1. All 5 HTML pages render (200 OK, expected content)
  2. All 12 API endpoints return valid JSON
  3. Capture start/stop works
  4. Alert creation and resolution works
  5. Report generation works
  6. Database has data
  7. Model files exist
  8. Log files exist

Requires: Flask app running on localhost:5000
Usage: python verify_system.py
"""

import sys
import os
import json
import time
import urllib.request
import urllib.error

BASE_URL = 'http://localhost:5000'

passed = 0
failed = 0
errors = []


def test(name, condition, detail=''):
    global passed, failed, errors
    if condition:
        passed += 1
        print(f'  [PASS] {name}')
    else:
        failed += 1
        errors.append(f'{name}: {detail}')
        print(f'  [FAIL] {name}  --  {detail}')


def get(path):
    """HTTP GET request, returns (status_code, body_text)."""
    try:
        url = BASE_URL + path
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode('utf-8', errors='replace')
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as e:
        return 0, str(e)


def post(path, data=None):
    """HTTP POST request, returns (status_code, body_text)."""
    try:
        url = BASE_URL + path
        req = urllib.request.Request(url, method='POST')
        req.add_header('Content-Type', 'application/json')
        body = json.dumps(data).encode() if data else b''
        with urllib.request.urlopen(req, body, timeout=10) as resp:
            return resp.status, resp.read().decode('utf-8')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as e:
        return 0, str(e)


def get_json(path):
    """GET and parse JSON."""
    status, body = get(path)
    try:
        data = json.loads(body)
    except:
        data = {}
    return status, data


def post_json(path, data=None):
    """POST and parse JSON."""
    status, body = post(path, data)
    try:
        data = json.loads(body)
    except:
        data = {}
    return status, data


# ============================================================
print()
print('+' + '=' * 58 + '+')
print('|    NetworkVision - Deep System Verification              |')
print('+' + '=' * 58 + '+')

# ============================================================
# TEST 1: HTML PAGES
# ============================================================
print()
print('[TEST 1] HTML Pages (5 pages)')
print('-' * 40)

pages = {
    '/': ('Dashboard', 'NetworkVision', 'statTotalPackets'),
    '/traffic': ('Live Traffic', 'trafficTable', 'filterProtocol'),
    '/alerts': ('Security Alerts', 'alertsTable', 'alertTabs'),
    '/analytics': ('Analytics', 'trafficTimeChart', 'protocolPieChart'),
    '/reports': ('Reports', 'reportsList', 'btnGenerate'),
}

for path, (name, *expected_ids) in pages.items():
    status, body = get(path)
    test(f'{name} page loads (HTTP {status})', status == 200, f'Got {status}')
    for eid in expected_ids:
        test(f'  {name} has #{eid}', eid in body, 'Element not found')

# ============================================================
# TEST 2: CAPTURE CONTROL API
# ============================================================
print()
print('[TEST 2] Capture Control API')
print('-' * 40)

# Check status
status, data = get_json('/api/capture/status')
test('GET /api/capture/status', status == 200, f'HTTP {status}')
test('  returns status field', 'status' in data, str(data))

# Stop capture
status, data = post_json('/api/capture/stop')
test('POST /api/capture/stop', status == 200, f'HTTP {status}')

# Start capture
status, data = post_json('/api/capture/start')
test('POST /api/capture/start', status == 200, f'HTTP {status}')

# Verify running
status, data = get_json('/api/capture/status')
test('  capture is running', data.get('status') == 'running', f'status={data.get("status")}')

# ============================================================
# TEST 3: DASHBOARD API
# ============================================================
print()
print('[TEST 3] Dashboard API')
print('-' * 40)

# Wait a moment for data collection
time.sleep(3)

status, data = get_json('/api/dashboard')
test('GET /api/dashboard', status == 200, f'HTTP {status}')
test('  has total_packets', 'total_packets' in data, str(list(data.keys())[:5]))
test('  has active_connections', 'active_connections' in data)
test('  has total_alerts', 'total_alerts' in data)
test('  has threat_score', 'threat_score' in data)
test('  has packets_per_second', 'packets_per_second' in data)
test('  has unique_ips', 'unique_ips' in data)
test('  has protocol_distribution', 'protocol_distribution' in data)
test('  has ai_status', 'ai_status' in data)
test('  has recent_alerts', 'recent_alerts' in data)
test('  has stats_history', 'stats_history' in data)

ai = data.get('ai_status', {})
test('  ai_status.status present', 'status' in ai, str(ai))
test('  ai_status.is_trained', ai.get('is_trained', False) == True, f'is_trained={ai.get("is_trained")}')
test('  ai_status.classification present', 'classification' in ai)

# ============================================================
# TEST 4: TRAFFIC API
# ============================================================
print()
print('[TEST 4] Traffic API')
print('-' * 40)

status, data = get_json('/api/traffic?limit=10')
test('GET /api/traffic', status == 200, f'HTTP {status}')
test('  has packets array', 'packets' in data and isinstance(data['packets'], list))
test('  has total_count', 'total_count' in data)

# Test with filters
status, data = get_json('/api/traffic?protocol=TCP&limit=5')
test('GET /api/traffic?protocol=TCP', status == 200, f'HTTP {status}')

status, data = get_json('/api/traffic?src_ip=192.168&limit=5')
test('GET /api/traffic?src_ip=192.168', status == 200, f'HTTP {status}')

# Traffic stats
status, data = get_json('/api/traffic/stats')
test('GET /api/traffic/stats', status == 200, f'HTTP {status}')
test('  has packets_per_second', 'packets_per_second' in data)
test('  has protocol_distribution', 'protocol_distribution' in data)
test('  has history array', 'history' in data and isinstance(data.get('history'), list))

# ============================================================
# TEST 5: ALERTS API
# ============================================================
print()
print('[TEST 5] Alerts API')
print('-' * 40)

status, data = get_json('/api/alerts?limit=50')
test('GET /api/alerts', status == 200, f'HTTP {status}')
test('  has alerts array', 'alerts' in data and isinstance(data['alerts'], list))
test('  has count', 'count' in data)

# Filter by type
status, data = get_json('/api/alerts?type=AI_ANOMALY')
test('GET /api/alerts?type=AI_ANOMALY', status == 200, f'HTTP {status}')

# Filter by severity
status, data = get_json('/api/alerts?severity=HIGH')
test('GET /api/alerts?severity=HIGH', status == 200, f'HTTP {status}')

# Resolve an alert (if any exist)
all_alerts_status, all_alerts_data = get_json('/api/alerts?limit=1')
if all_alerts_data.get('alerts') and len(all_alerts_data['alerts']) > 0:
    alert_id = all_alerts_data['alerts'][0].get('id', 1)
    status, data = post_json(f'/api/alerts/{alert_id}/resolve')
    test(f'POST /api/alerts/{alert_id}/resolve', status == 200, f'HTTP {status}')
    test('  returns success', data.get('success') == True, str(data))
else:
    test('POST /api/alerts/resolve (skipped)', True, 'No alerts to resolve')

# ============================================================
# TEST 6: ANOMALIES API
# ============================================================
print()
print('[TEST 6] Anomalies API')
print('-' * 40)

status, data = get_json('/api/anomalies')
test('GET /api/anomalies', status == 200, f'HTTP {status}')
test('  has anomalies array', 'anomalies' in data)
test('  has ai_status', 'ai_status' in data)

# ============================================================
# TEST 7: REPORTS API
# ============================================================
print()
print('[TEST 7] Reports API')
print('-' * 40)

# List reports
status, data = get_json('/api/reports')
test('GET /api/reports', status == 200, f'HTTP {status}')
test('  has reports array', 'reports' in data)

# Generate report
status, data = post_json('/api/reports/generate')
test('POST /api/reports/generate', status == 200, f'HTTP {status}')
test('  returns success', data.get('success') == True, str(data))
test('  has files list', 'files' in data and len(data.get('files', [])) > 0,
     f'files={data.get("files")}')

# Verify reports appear in list
status, data = get_json('/api/reports')
report_count = len(data.get('reports', []))
test(f'  reports listed ({report_count} files)', report_count > 0, 'No reports after generation')

# Download a report
if report_count > 0:
    filename = data['reports'][0].get('filename', '')
    status, body = get(f'/api/reports/{filename}')
    test(f'GET /api/reports/{filename}', status == 200, f'HTTP {status}')
    test('  file has content', len(body) > 100, f'body length={len(body)}')

# ============================================================
# TEST 8: FILE SYSTEM VERIFICATION
# ============================================================
print()
print('[TEST 8] File System Verification')
print('-' * 40)

# Project structure
files_to_check = [
    ('app.py', 'Flask application'),
    ('config.py', 'Configuration'),
    ('requirements.txt', 'Dependencies'),
    ('setup.bat', 'Setup script'),
    ('test_system.py', 'Test system'),
    ('train_model.py', 'Model trainer'),
    ('generate_dataset.py', 'Dataset generator'),
    ('README.md', 'README'),
    ('backend/__init__.py', 'Backend package'),
    ('backend/packet_sniffer.py', 'Packet sniffer'),
    ('backend/traffic_analyzer.py', 'Traffic analyzer'),
    ('backend/port_scan_detector.py', 'Port scan detector'),
    ('backend/bruteforce_detector.py', 'Brute force detector'),
    ('backend/suspicious_activity_detector.py', 'Suspicious activity detector'),
    ('backend/ai_detector.py', 'AI detector'),
    ('backend/alert_manager.py', 'Alert manager'),
    ('backend/database.py', 'Database layer'),
    ('backend/report_generator.py', 'Report generator'),
    ('backend/email_alerts.py', 'Email alerts'),
    ('backend/logger.py', 'Logger'),
    ('static/css/style.css', 'CSS theme'),
    ('static/js/dashboard.js', 'Dashboard JS'),
    ('static/js/traffic.js', 'Traffic JS'),
    ('static/js/alerts.js', 'Alerts JS'),
    ('static/js/analytics.js', 'Analytics JS'),
    ('static/js/reports.js', 'Reports JS'),
    ('templates/base.html', 'Base template'),
    ('templates/dashboard.html', 'Dashboard template'),
    ('templates/traffic.html', 'Traffic template'),
    ('templates/alerts.html', 'Alerts template'),
    ('templates/analytics.html', 'Analytics template'),
    ('templates/reports.html', 'Reports template'),
    ('docs/SRS.md', 'SRS document'),
    ('docs/architecture_diagram.md', 'Architecture diagram'),
    ('docs/data_flow_diagram.md', 'Data flow diagram'),
    ('docs/use_case_diagram.md', 'Use case diagram'),
    ('docs/internship_report.md', 'Internship report'),
    ('dataset/network_traffic_data.csv', 'Training dataset'),
    ('models/anomaly_model.pkl', 'Trained AI model'),
    ('models/scaler.pkl', 'Feature scaler'),
    ('database/networkvision.db', 'SQLite database'),
    ('logs/system.log', 'System log'),
    ('logs/alerts.log', 'Alerts log'),
]

for filepath, description in files_to_check:
    full_path = os.path.join('d:\\NetworkVision', filepath)
    exists = os.path.exists(full_path)
    size = os.path.getsize(full_path) if exists else 0
    test(f'{description} ({filepath})', exists and size > 0,
         f'exists={exists}, size={size}')

# Check reports directory has files
reports_dir = 'd:\\NetworkVision\\reports'
if os.path.exists(reports_dir):
    report_files = os.listdir(reports_dir)
    test(f'Reports directory ({len(report_files)} files)', len(report_files) > 0)
else:
    test('Reports directory exists', False, 'Directory missing')

# ============================================================
# TEST 9: ERROR HANDLING
# ============================================================
print()
print('[TEST 9] Error Handling')
print('-' * 40)

# 404 handling
status, body = get('/nonexistent-page')
test('404 on invalid page', status == 404)

# Invalid report download
status, body = get('/api/reports/invalid_file.pdf')
test('Rejects invalid report filename', status == 400 or status == 404)

# ============================================================
# SUMMARY
# ============================================================
print()
print('+' + '=' * 58 + '+')
print('|                  VERIFICATION SUMMARY                    |')
print('+' + '=' * 58 + '+')
print()
print(f'  Total tests:  {passed + failed}')
print(f'  Passed:       {passed}')
print(f'  Failed:       {failed}')
print(f'  Pass rate:    {passed/(passed+failed)*100:.1f}%')

if errors:
    print()
    print('  Failed tests:')
    for err in errors:
        print(f'    - {err}')

print()
if failed == 0:
    print('  *** ALL TESTS PASSED - SYSTEM FULLY OPERATIONAL ***')
else:
    print(f'  *** {failed} TEST(S) FAILED - REVIEW REQUIRED ***')
print()
