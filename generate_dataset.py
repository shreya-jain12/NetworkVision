"""
NetworkVision - Dataset Generator
====================================
Generates a realistic, labeled network traffic dataset (CSV)
for training the Isolation Forest anomaly detection model.

The dataset includes 5 traffic profiles:
    1. Normal (quiet)     — Low activity home/office baseline
    2. Normal (moderate)  — Typical business-hours traffic
    3. Normal (busy)      — Peak-hour or download-heavy traffic
    4. Attack (port scan) — High port diversity, small packets
    5. Attack (brute force) — Repeated connections to few ports
    6. Attack (DDoS)      — Extreme packet/connection rate
    7. Attack (exfiltration) — Large packets to few destinations

Features (per 5-second window):
    - packet_rate        : Packets per second
    - connection_rate    : New TCP connections per second
    - unique_ip_count    : Unique source/dest IPs in window
    - unique_port_count  : Unique destination ports in window
    - avg_packet_size    : Mean packet size in bytes
    - label              : 0 = Normal, 1 = Anomaly

Output:
    dataset/network_traffic_data.csv

Usage:
    python generate_dataset.py
"""

import os
import sys
import csv
import random
import numpy as np
from datetime import datetime, timedelta

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Output directory
DATASET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset')
DATASET_FILE = os.path.join(DATASET_DIR, 'network_traffic_data.csv')

# Ensure directory exists
os.makedirs(DATASET_DIR, exist_ok=True)

# ============================================================
# TRAFFIC PROFILE GENERATORS
# ============================================================

def generate_normal_quiet(n):
    """
    Normal quiet traffic - Off-hours, minimal activity.
    Typical of a home network at night or idle office.
    """
    samples = []
    for _ in range(n):
        samples.append({
            'packet_rate': round(random.gauss(5.0, 2.0), 2),
            'connection_rate': round(random.gauss(1.5, 0.8), 2),
            'unique_ip_count': random.randint(2, 10),
            'unique_port_count': random.randint(2, 6),
            'avg_packet_size': round(random.gauss(450, 150), 1),
            'label': 0,
            'traffic_type': 'normal_quiet'
        })
    return samples


def generate_normal_moderate(n):
    """
    Normal moderate traffic - Business hours, web browsing,
    email, video calls, cloud services.
    """
    samples = []
    for _ in range(n):
        samples.append({
            'packet_rate': round(random.gauss(40.0, 15.0), 2),
            'connection_rate': round(random.gauss(12.0, 4.0), 2),
            'unique_ip_count': random.randint(15, 50),
            'unique_port_count': random.randint(10, 30),
            'avg_packet_size': round(random.gauss(650, 150), 1),
            'label': 0,
            'traffic_type': 'normal_moderate'
        })
    return samples


def generate_normal_busy(n):
    """
    Normal busy traffic - Peak hours, file downloads,
    streaming, software updates, backups.
    """
    samples = []
    for _ in range(n):
        samples.append({
            'packet_rate': round(random.gauss(450.0, 150.0), 2),
            'connection_rate': round(random.gauss(45.0, 15.0), 2),
            'unique_ip_count': random.randint(30, 100),
            'unique_port_count': random.randint(15, 60),
            'avg_packet_size': round(random.gauss(1100, 200), 1),
            'label': 0,
            'traffic_type': 'normal_busy'
        })
    return samples


def generate_attack_port_scan(n):
    """
    Port scan attack - Attacker probes many ports on target.
    Characteristics: very high port count, small SYN packets,
    moderate packet rate, few unique IPs (attacker + target).
    """
    samples = []
    for _ in range(n):
        scan_intensity = random.choice(['slow', 'medium', 'fast'])

        if scan_intensity == 'slow':
            pkt_rate = round(random.gauss(80, 20), 2)
            conn_rate = round(random.gauss(40, 10), 2)
            port_count = random.randint(50, 150)
        elif scan_intensity == 'medium':
            pkt_rate = round(random.gauss(250, 50), 2)
            conn_rate = round(random.gauss(120, 30), 2)
            port_count = random.randint(150, 400)
        else:  # fast
            pkt_rate = round(random.gauss(600, 120), 2)
            conn_rate = round(random.gauss(300, 60), 2)
            port_count = random.randint(400, 1000)

        samples.append({
            'packet_rate': max(10, pkt_rate),
            'connection_rate': max(5, conn_rate),
            'unique_ip_count': random.randint(1, 5),
            'unique_port_count': port_count,
            'avg_packet_size': round(random.gauss(60, 15), 1),
            'label': 1,
            'traffic_type': f'attack_port_scan_{scan_intensity}'
        })
    return samples


def generate_attack_brute_force(n):
    """
    Brute force attack - Repeated authentication attempts
    to SSH (22), RDP (3389), FTP (21), etc.
    Characteristics: high connection rate to 1-2 ports,
    small packets (login payloads), single source IP.
    """
    samples = []
    for _ in range(n):
        intensity = random.choice(['low', 'medium', 'high'])

        if intensity == 'low':
            pkt_rate = round(random.gauss(60, 15), 2)
            conn_rate = round(random.gauss(25, 8), 2)
        elif intensity == 'medium':
            pkt_rate = round(random.gauss(150, 30), 2)
            conn_rate = round(random.gauss(75, 15), 2)
        else:
            pkt_rate = round(random.gauss(350, 70), 2)
            conn_rate = round(random.gauss(180, 30), 2)

        samples.append({
            'packet_rate': max(10, pkt_rate),
            'connection_rate': max(5, conn_rate),
            'unique_ip_count': random.randint(1, 3),
            'unique_port_count': random.randint(1, 3),
            'avg_packet_size': round(random.gauss(90, 30), 1),
            'label': 1,
            'traffic_type': f'attack_brute_force_{intensity}'
        })
    return samples


def generate_attack_ddos(n):
    """
    DDoS attack - Massive packet flood from many sources.
    Characteristics: extreme packet rate, many source IPs,
    very small packets, targeting few ports.
    """
    samples = []
    for _ in range(n):
        scale = random.choice(['small', 'medium', 'large'])

        if scale == 'small':
            pkt_rate = round(random.gauss(1500, 300), 2)
            ip_count = random.randint(100, 300)
        elif scale == 'medium':
            pkt_rate = round(random.gauss(4000, 800), 2)
            ip_count = random.randint(300, 1000)
        else:
            pkt_rate = round(random.gauss(10000, 2000), 2)
            ip_count = random.randint(1000, 4000)

        samples.append({
            'packet_rate': max(500, pkt_rate),
            'connection_rate': round(random.gauss(pkt_rate * 0.4, pkt_rate * 0.1), 2),
            'unique_ip_count': ip_count,
            'unique_port_count': random.randint(1, 5),
            'avg_packet_size': round(random.gauss(64, 15), 1),
            'label': 1,
            'traffic_type': f'attack_ddos_{scale}'
        })
    return samples


def generate_attack_exfiltration(n):
    """
    Data exfiltration - Unauthorized data transfer to external server.
    Characteristics: sustained large packets to 1-2 destinations,
    low port diversity, moderate packet rate.
    """
    samples = []
    for _ in range(n):
        samples.append({
            'packet_rate': round(random.gauss(300, 50), 2),
            'connection_rate': round(random.gauss(3.0, 1.0), 2),
            'unique_ip_count': random.randint(1, 3),
            'unique_port_count': random.randint(1, 2),
            'avg_packet_size': round(random.gauss(1450, 30), 1),
            'label': 1,
            'traffic_type': 'attack_exfiltration'
        })
    return samples


# ============================================================
# MAIN GENERATOR
# ============================================================
def generate_dataset():
    """
    Generate the complete labeled dataset and save as CSV.

    Distribution:
        - 700 Normal samples (70%)
            - 200 quiet
            - 300 moderate
            - 200 busy
        - 300 Attack samples (30%)
            - 80 port scan
            - 80 brute force
            - 80 DDoS
            - 60 exfiltration
    """
    print()
    print('+' + '=' * 58 + '+')
    print('|      NetworkVision - Dataset Generator                  |')
    print('|   Network Traffic Training Dataset (CSV)                |')
    print('+' + '=' * 58 + '+')
    print()

    all_samples = []

    # Normal traffic (70%)
    print('[1/7] Generating normal quiet traffic (200 samples)...')
    all_samples.extend(generate_normal_quiet(200))

    print('[2/7] Generating normal moderate traffic (300 samples)...')
    all_samples.extend(generate_normal_moderate(300))

    print('[3/7] Generating normal busy traffic (200 samples)...')
    all_samples.extend(generate_normal_busy(200))

    # Attack traffic (30%)
    print('[4/7] Generating port scan attacks (80 samples)...')
    all_samples.extend(generate_attack_port_scan(80))

    print('[5/7] Generating brute force attacks (80 samples)...')
    all_samples.extend(generate_attack_brute_force(80))

    print('[6/7] Generating DDoS attacks (80 samples)...')
    all_samples.extend(generate_attack_ddos(80))

    print('[7/7] Generating data exfiltration (60 samples)...')
    all_samples.extend(generate_attack_exfiltration(60))

    # Clamp negative values (from Gaussian distributions)
    for s in all_samples:
        s['packet_rate'] = max(0.1, s['packet_rate'])
        s['connection_rate'] = max(0.1, s['connection_rate'])
        s['unique_ip_count'] = max(1, s['unique_ip_count'])
        s['unique_port_count'] = max(1, s['unique_port_count'])
        s['avg_packet_size'] = max(40, s['avg_packet_size'])

    # Shuffle
    random.shuffle(all_samples)

    # Add timestamp and index
    base_time = datetime(2026, 6, 1, 0, 0, 0)
    for i, sample in enumerate(all_samples):
        sample['timestamp'] = (base_time + timedelta(seconds=i * 5)).isoformat()
        sample['sample_id'] = i + 1

    # Write CSV
    fieldnames = [
        'sample_id', 'timestamp', 'packet_rate', 'connection_rate',
        'unique_ip_count', 'unique_port_count', 'avg_packet_size',
        'label', 'traffic_type'
    ]

    with open(DATASET_FILE, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_samples)

    # Summary statistics
    normal_count = sum(1 for s in all_samples if s['label'] == 0)
    attack_count = sum(1 for s in all_samples if s['label'] == 1)

    print()
    print('=' * 60)
    print('  DATASET GENERATED SUCCESSFULLY')
    print('=' * 60)
    print(f'  Output file: {DATASET_FILE}')
    print(f'  Total samples: {len(all_samples)}')
    print(f'  Normal samples: {normal_count} ({normal_count/len(all_samples)*100:.0f}%)')
    print(f'  Attack samples: {attack_count} ({attack_count/len(all_samples)*100:.0f}%)')
    print()

    # Per-type breakdown
    type_counts = {}
    for s in all_samples:
        base_type = s['traffic_type'].rsplit('_', 1)[0] if 'attack' in s['traffic_type'] else s['traffic_type']
        type_counts[base_type] = type_counts.get(base_type, 0) + 1

    print('  Breakdown by traffic type:')
    for ttype, count in sorted(type_counts.items()):
        print(f'    {ttype:30s}  {count:4d} samples')

    print()
    print('  Feature ranges:')
    for feat in ['packet_rate', 'connection_rate', 'unique_ip_count',
                 'unique_port_count', 'avg_packet_size']:
        values = [s[feat] for s in all_samples]
        print(f'    {feat:20s}  min={min(values):8.1f}  max={max(values):8.1f}  '
              f'mean={np.mean(values):8.1f}  std={np.std(values):8.1f}')

    print()
    file_size = os.path.getsize(DATASET_FILE)
    print(f'  File size: {file_size:,} bytes')
    print()

    return DATASET_FILE


if __name__ == '__main__':
    generate_dataset()
