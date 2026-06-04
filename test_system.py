"""
NetworkVision - System Testing Script
========================================
Provides simulation functions to test all detection modules
without requiring actual network attacks. Useful for verifying
the system during development and demonstration.

Test Modes:
    1. Port Scan Simulation    — Sends sequential SYN packets to multiple ports
    2. Brute Force Simulation  — Repeated connections to SSH/RDP ports
    3. Traffic Spike Simulation — Burst of packets from single IP
    4. AI Anomaly Simulation   — Abnormal feature vectors
    5. Full System Test        — Runs all simulations sequentially

Usage:
    python test_system.py [test_name]

    test_name options:
        port_scan    — Test port scan detection
        brute_force  — Test brute force detection
        spike        — Test traffic spike detection
        ai           — Test AI anomaly detection
        full         — Run all tests (default)
"""

import sys
import os
import time
import random
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import (
    PORT_SCAN_THRESHOLD, BRUTE_FORCE_THRESHOLD,
    BRUTE_FORCE_PORTS, EXCESSIVE_PACKET_THRESHOLD
)
from backend.database import init_db, get_alerts, get_traffic_count
from backend.logger import get_system_logger
from backend.packet_sniffer import PacketSniffer
from backend.traffic_analyzer import TrafficAnalyzer
from backend.port_scan_detector import PortScanDetector
from backend.bruteforce_detector import BruteForceDetector
from backend.suspicious_activity_detector import SuspiciousActivityDetector
from backend.ai_detector import AIDetector
from backend.alert_manager import alert_manager

logger = get_system_logger('TestSystem')


def print_header(title):
    """Print a formatted test section header."""
    print()
    print('=' * 60)
    print(f'  {title}')
    print('=' * 60)


def print_result(test_name, passed, details=''):
    """Print a test result with pass/fail indicator."""
    status = '✓ PASS' if passed else '✗ FAIL'
    color = '\033[92m' if passed else '\033[91m'
    reset = '\033[0m'
    print(f'  {color}{status}{reset}  {test_name}')
    if details:
        print(f'         {details}')


# ============================================================
# TEST 1: PORT SCAN DETECTION
# ============================================================
def test_port_scan():
    """
    Simulate a port scan by sending packets to many sequential ports
    from a single source IP. Verifies that the port scan detector
    generates an alert.
    """
    print_header('TEST 1: Port Scan Detection')

    detector = PortScanDetector()
    attacker_ip = '10.0.0.100'
    target_ip = '192.168.1.1'

    print(f'  Simulating port scan from {attacker_ip}')
    print(f'  Scanning {PORT_SCAN_THRESHOLD + 10} ports...')

    # Initial alert count
    initial_alerts = len(get_alerts(alert_type='PORT_SCAN'))

    # Simulate sequential port scan
    for port in range(1, PORT_SCAN_THRESHOLD + 11):
        packet = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': attacker_ip,
            'dst_ip': target_ip,
            'src_port': random.randint(49152, 65535),
            'dst_port': port,
            'protocol': 'TCP',
            'packet_size': 60,
            'flags': 'S',  # SYN scan
            'info': f'TCP SYN to port {port}'
        }
        detector.process_packet(packet)

    # Check if alert was generated
    time.sleep(0.5)
    new_alerts = len(get_alerts(alert_type='PORT_SCAN'))
    alert_generated = new_alerts > initial_alerts

    print_result('Port scan detected', alert_generated,
                 f'Alerts: {initial_alerts} → {new_alerts}')

    # Check stats
    stats = detector.get_stats()
    print_result('Scan classified', stats['total_scans_detected'] > 0,
                 f'Type detected: SYN/Sequential/Fast')

    return alert_generated


# ============================================================
# TEST 2: BRUTE FORCE DETECTION
# ============================================================
def test_brute_force():
    """
    Simulate a brute force attack by sending many SYN packets to SSH
    port from a single IP. Verifies alert generation.
    """
    print_header('TEST 2: Brute Force Detection')

    detector = BruteForceDetector()
    attacker_ip = '10.0.0.200'
    target_ip = '192.168.1.1'
    target_port = 22  # SSH

    print(f'  Simulating brute force on SSH from {attacker_ip}')
    print(f'  Sending {BRUTE_FORCE_THRESHOLD + 5} connection attempts...')

    initial_alerts = len(get_alerts(alert_type='BRUTE_FORCE'))

    for i in range(BRUTE_FORCE_THRESHOLD + 5):
        packet = {
            'timestamp': datetime.now().isoformat(),
            'src_ip': attacker_ip,
            'dst_ip': target_ip,
            'src_port': random.randint(49152, 65535),
            'dst_port': target_port,
            'protocol': 'TCP',
            'packet_size': 60,
            'flags': 'S',  # SYN (connection attempt)
            'info': f'TCP SYN to SSH attempt {i + 1}'
        }
        detector.process_packet(packet)

    time.sleep(0.5)
    new_alerts = len(get_alerts(alert_type='BRUTE_FORCE'))
    alert_generated = new_alerts > initial_alerts

    print_result('Brute force detected', alert_generated,
                 f'Alerts: {initial_alerts} → {new_alerts}')

    stats = detector.get_stats()
    print_result('Attack tracked', stats['total_attacks_detected'] > 0,
                 f'Attacks detected: {stats["total_attacks_detected"]}')

    return alert_generated


# ============================================================
# TEST 3: TRAFFIC SPIKE DETECTION
# ============================================================
def test_traffic_spike():
    """
    Simulate a traffic spike by first establishing a baseline rate
    and then injecting a burst of traffic.
    """
    print_header('TEST 3: Traffic Spike Detection')

    detector = SuspiciousActivityDetector()
    source_ip = '10.0.0.50'

    print('  Establishing baseline traffic...')

    # Feed normal traffic for baseline (low rate)
    for i in range(20):
        detector.analyze(current_pps=random.uniform(5, 15))
        time.sleep(0.05)

    print('  Injecting traffic spike...')

    # Now spike the rate
    initial_alerts = len(get_alerts(alert_type='TRAFFIC_SPIKE'))
    detector.analyze(current_pps=200)  # Big spike

    time.sleep(0.5)
    new_alerts = len(get_alerts(alert_type='TRAFFIC_SPIKE'))
    spike_detected = new_alerts > initial_alerts

    print_result('Traffic spike detected', spike_detected,
                 f'Alerts: {initial_alerts} → {new_alerts}')

    score = detector.get_threat_score()
    print_result('Threat score generated', score > 0,
                 f'Current threat score: {score}')

    return spike_detected


# ============================================================
# TEST 4: AI ANOMALY DETECTION
# ============================================================
def test_ai_anomaly():
    """
    Test AI anomaly detection by training on normal samples and
    then predicting with abnormal feature vectors.
    """
    print_header('TEST 4: AI Anomaly Detection')

    detector = AIDetector()

    print('  Training AI model with normal traffic samples...')

    # Generate normal training data
    for i in range(150):
        features = {
            'packet_rate': random.uniform(5, 20),
            'connection_rate': random.uniform(1, 5),
            'unique_ip_count': random.randint(5, 30),
            'unique_port_count': random.randint(3, 15),
            'avg_packet_size': random.uniform(200, 800)
        }
        detector.collect_sample(features)

    status = detector.get_status()
    model_trained = status.get('is_trained', False)
    print_result('Model trained', model_trained,
                 f'Samples used: {status.get("samples_collected", 0)}')

    if not model_trained:
        print('  Skipping prediction test (model not trained)')
        return False

    print('  Testing with normal traffic...')
    normal_result = detector.predict({
        'packet_rate': 10,
        'connection_rate': 3,
        'unique_ip_count': 15,
        'unique_port_count': 8,
        'avg_packet_size': 500
    })

    if normal_result:
        print_result('Normal traffic classified',
                     normal_result['classification'] == 'Normal',
                     f'Classification: {normal_result["classification"]}, '
                     f'Score: {normal_result["threat_score"]}')

    print('  Testing with anomalous traffic...')
    anomaly_result = detector.predict({
        'packet_rate': 500,        # Very high
        'connection_rate': 200,     # Very high
        'unique_ip_count': 500,    # Very high
        'unique_port_count': 300,  # Very high
        'avg_packet_size': 50      # Very small (unusual)
    })

    if anomaly_result:
        is_flagged = anomaly_result['classification'] != 'Normal'
        print_result('Anomalous traffic detected', is_flagged,
                     f'Classification: {anomaly_result["classification"]}, '
                     f'Score: {anomaly_result["threat_score"]}')
        return is_flagged

    return False


# ============================================================
# TEST 5: FULL SYSTEM INTEGRATION
# ============================================================
def test_full_system():
    """
    Run all detection module tests and provide a summary.
    Tests the complete pipeline from packet input to alert generation.
    """
    print_header('FULL SYSTEM INTEGRATION TEST')
    print()

    results = {}

    # Run all tests
    results['port_scan'] = test_port_scan()
    results['brute_force'] = test_brute_force()
    results['traffic_spike'] = test_traffic_spike()
    results['ai_anomaly'] = test_ai_anomaly()

    # Summary
    print_header('TEST SUMMARY')

    total = len(results)
    passed = sum(1 for v in results.values() if v)

    for test_name, result in results.items():
        status = '✓ PASS' if result else '✗ FAIL'
        print(f'  {status}  {test_name}')

    print()
    print(f'  Results: {passed}/{total} tests passed')

    # Database stats
    total_traffic = get_traffic_count()
    all_alerts = get_alerts(limit=1000)
    print(f'  Database: {total_traffic} traffic records, {len(all_alerts)} alerts')

    if passed == total:
        print()
        print('  ✓ All systems operational!')
    else:
        print()
        print('  ⚠ Some tests failed. Review the output above.')

    return passed == total


# ============================================================
# MAIN
# ============================================================
if __name__ == '__main__':
    print()
    print('╔══════════════════════════════════════════════════════════╗')
    print('║         NetworkVision — System Test Suite               ║')
    print('║   AI-Powered Network Traffic Monitoring & Detection     ║')
    print('╚══════════════════════════════════════════════════════════╝')

    # Initialize database
    init_db()

    # Parse command line argument
    test_name = sys.argv[1] if len(sys.argv) > 1 else 'full'

    test_map = {
        'port_scan': test_port_scan,
        'brute_force': test_brute_force,
        'spike': test_traffic_spike,
        'ai': test_ai_anomaly,
        'full': test_full_system
    }

    if test_name in test_map:
        test_map[test_name]()
    else:
        print(f'  Unknown test: {test_name}')
        print(f'  Available: {", ".join(test_map.keys())}')

    print()
