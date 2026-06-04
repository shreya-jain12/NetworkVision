"""
NetworkVision - Suspicious Activity Detection (MODULE 5)
==========================================================
Detects various suspicious traffic patterns including traffic spikes,
unusual packet rates, abnormal connection patterns, and excessive
requests from single IPs.

Purpose:
    - Detect traffic spikes (rate > mean + N*σ)
    - Detect unusual per-IP packet rates
    - Detect abnormal connection patterns (IP connecting to many destinations)
    - Detect excessive requests from single IPs
    - Generate weighted threat scores (0-100)
    - Create alerts via AlertManager

Detection Logic:
    1. Traffic Spike: Rolling average with standard deviation; spike if current
       rate exceeds mean + (SPIKE_STD_MULTIPLIER × σ)
    2. Per-IP Rate: Flag if single IP sends > SINGLE_IP_PACKET_RATE packets/sec
    3. Abnormal Connections: Flag if IP connects to > SINGLE_IP_DEST_LIMIT unique
       destinations in the analysis window
    4. Excessive Requests: Flag if IP sends > EXCESSIVE_PACKET_THRESHOLD packets
       within EXCESSIVE_PACKET_WINDOW seconds

Threat Score:
    Weighted combination of all indicators (0-100 scale)
"""

import threading
import time
import math
from datetime import datetime
from collections import defaultdict, deque

from config import (
    SPIKE_STD_MULTIPLIER, SINGLE_IP_PACKET_RATE,
    SINGLE_IP_DEST_LIMIT, EXCESSIVE_PACKET_THRESHOLD,
    EXCESSIVE_PACKET_WINDOW
)
from backend.logger import get_system_logger
from backend.alert_manager import alert_manager

logger = get_system_logger('SuspiciousDetector')


class SuspiciousActivityDetector:
    """
    Detects suspicious traffic patterns and generates threat scores.

    Monitors multiple indicators of suspicious behavior and combines
    them into a weighted threat score for each source IP.

    Attributes:
        _rate_history: Deque of historical packet rates for baseline
        _per_ip_packets: Dict mapping src_ip → deque of timestamps
        _per_ip_destinations: Dict mapping src_ip → set of dst_ips
        _alerted_ips: Dict mapping src_ip → last alert timestamp
        _lock: Thread lock for concurrent access safety
    """

    def __init__(self):
        """Initialize the SuspiciousActivityDetector."""
        # Global traffic rate history for baseline (last 100 readings)
        self._rate_history = deque(maxlen=100)
        self._current_rate = 0.0

        # Per-IP packet timestamps for rate calculation
        self._per_ip_packets = defaultdict(lambda: deque(maxlen=5000))

        # Per-IP destination tracking
        self._per_ip_destinations = defaultdict(set)

        # Per-IP total packet count in current window
        self._per_ip_count = defaultdict(int)

        # Cooldown tracking
        self._alerted_ips = {}  # src_ip → last alert timestamp
        self._alert_cooldown = 300  # 5 minutes

        # Global threat score
        self._global_threat_score = 0.0

        self._lock = threading.Lock()
        self._stats = {
            'total_suspicious_detected': 0,
            'traffic_spikes': 0,
            'high_rate_ips': 0,
            'abnormal_connection_ips': 0,
            'excessive_request_ips': 0,
            'current_threat_score': 0.0
        }

        logger.info('SuspiciousActivityDetector initialized')

    def process_packet(self, packet_data):
        """
        Process a packet and update all tracking data.
        Called as a callback from the PacketSniffer.

        Args:
            packet_data: Dict with keys: src_ip, dst_ip, dst_port,
                        protocol, packet_size, timestamp
        """
        src_ip = packet_data.get('src_ip', '')
        dst_ip = packet_data.get('dst_ip', '')
        now = time.time()

        if not src_ip:
            return

        with self._lock:
            # Track per-IP packet timestamps
            self._per_ip_packets[src_ip].append(now)

            # Track per-IP destinations
            if dst_ip:
                self._per_ip_destinations[src_ip].add(dst_ip)

            # Track per-IP packet count
            self._per_ip_count[src_ip] += 1

    def analyze(self, current_pps=0.0):
        """
        Run full analysis of all suspicious activity indicators.
        Called periodically by the background scheduler.

        Args:
            current_pps: Current global packets-per-second rate

        Returns:
            Dict with analysis results including threat score and flagged IPs
        """
        now = time.time()
        results = {
            'timestamp': datetime.now().isoformat(),
            'threat_score': 0.0,
            'spike_detected': False,
            'suspicious_ips': [],
            'indicators': []
        }

        with self._lock:
            # --- 1. Traffic Spike Detection ---
            spike_result = self._check_traffic_spike(current_pps)
            if spike_result:
                results['spike_detected'] = True
                results['indicators'].append(spike_result)

            # --- 2. Per-IP Analysis ---
            suspicious_ips = []
            for src_ip in list(self._per_ip_packets.keys()):
                ip_result = self._analyze_ip(src_ip, now)
                if ip_result and ip_result['threat_score'] > 30:
                    suspicious_ips.append(ip_result)

            results['suspicious_ips'] = sorted(
                suspicious_ips, key=lambda x: x['threat_score'], reverse=True
            )[:10]

            # --- 3. Global Threat Score ---
            scores = [ip['threat_score'] for ip in suspicious_ips]
            if results['spike_detected']:
                scores.append(60)  # Spike adds to global score

            if scores:
                # Global score is max of all individual scores
                results['threat_score'] = min(max(scores), 100)
            else:
                results['threat_score'] = max(0, self._global_threat_score - 5)

            self._global_threat_score = results['threat_score']
            self._stats['current_threat_score'] = results['threat_score']

        # --- 4. Generate Alerts ---
        self._generate_alerts(results, now)

        return results

    def _check_traffic_spike(self, current_pps):
        """
        Check for global traffic spikes using statistical analysis.

        Args:
            current_pps: Current packets per second

        Returns:
            Dict with spike details if detected, None otherwise
        """
        self._rate_history.append(current_pps)

        if len(self._rate_history) < 10:
            return None  # Not enough data for baseline

        # Calculate mean and standard deviation
        rates = list(self._rate_history)
        mean_rate = sum(rates) / len(rates)
        if mean_rate < 1:
            return None  # Too little traffic for meaningful analysis

        variance = sum((r - mean_rate) ** 2 for r in rates) / len(rates)
        std_dev = math.sqrt(variance) if variance > 0 else 1.0

        threshold = mean_rate + (SPIKE_STD_MULTIPLIER * std_dev)

        if current_pps > threshold and current_pps > mean_rate * 2:
            multiplier = current_pps / max(mean_rate, 0.1)
            self._stats['traffic_spikes'] += 1

            return {
                'type': 'traffic_spike',
                'current_rate': current_pps,
                'mean_rate': mean_rate,
                'threshold': threshold,
                'multiplier': multiplier
            }

        return None

    def _analyze_ip(self, src_ip, now):
        """
        Analyze a single IP address for suspicious behavior.

        Args:
            src_ip: IP address to analyze
            now: Current timestamp

        Returns:
            Dict with IP analysis results and threat score
        """
        # Calculate per-IP packet rate (packets in last 10 seconds)
        cutoff = now - 10
        recent_packets = sum(
            1 for ts in self._per_ip_packets[src_ip]
            if ts >= cutoff
        )
        packet_rate = recent_packets / 10.0

        # Unique destinations
        unique_dests = len(self._per_ip_destinations.get(src_ip, set()))

        # Total packets in window
        total_packets = self._per_ip_count.get(src_ip, 0)

        # --- Calculate threat score components ---
        score = 0
        reasons = []

        # High packet rate
        if packet_rate > SINGLE_IP_PACKET_RATE:
            rate_score = min(40, (packet_rate / SINGLE_IP_PACKET_RATE) * 20)
            score += rate_score
            reasons.append(f'High packet rate: {packet_rate:.1f} pps')

        # Too many destinations
        if unique_dests > SINGLE_IP_DEST_LIMIT:
            dest_score = min(30, (unique_dests / SINGLE_IP_DEST_LIMIT) * 15)
            score += dest_score
            reasons.append(f'Many destinations: {unique_dests}')

        # Excessive total packets
        if total_packets > EXCESSIVE_PACKET_THRESHOLD:
            excess_score = min(30, (total_packets / EXCESSIVE_PACKET_THRESHOLD) * 15)
            score += excess_score
            reasons.append(f'Excessive packets: {total_packets}')

        if score <= 0:
            return None

        return {
            'ip': src_ip,
            'threat_score': min(round(score, 1), 100),
            'packet_rate': round(packet_rate, 1),
            'unique_destinations': unique_dests,
            'total_packets': total_packets,
            'reasons': reasons
        }

    def _generate_alerts(self, results, now):
        """
        Generate alerts based on analysis results.

        Args:
            results: Dict from analyze() with suspicious IPs and indicators
            now: Current timestamp
        """
        # Alert for traffic spike
        if results.get('spike_detected'):
            for indicator in results.get('indicators', []):
                if indicator.get('type') == 'traffic_spike':
                    # Check cooldown for spike alerts
                    last = self._alerted_ips.get('__SPIKE__', 0)
                    if now - last >= self._alert_cooldown:
                        alert_manager.create_traffic_spike_alert(
                            source_ip='NETWORK',
                            current_rate=indicator['current_rate'],
                            normal_rate=indicator['mean_rate'],
                            multiplier=indicator['multiplier']
                        )
                        self._alerted_ips['__SPIKE__'] = now
                        self._stats['traffic_spikes'] += 1

        # Alert for suspicious IPs
        for ip_result in results.get('suspicious_ips', []):
            if ip_result['threat_score'] < 50:
                continue

            ip = ip_result['ip']
            last = self._alerted_ips.get(ip, 0)
            if now - last >= self._alert_cooldown:
                activity_type = ', '.join(ip_result['reasons'][:2])
                alert_manager.create_suspicious_activity_alert(
                    source_ip=ip,
                    activity_type=activity_type,
                    threat_score=ip_result['threat_score'],
                    details=str(ip_result)
                )
                self._alerted_ips[ip] = now
                self._stats['total_suspicious_detected'] += 1

    def get_threat_score(self):
        """
        Get the current global threat score.

        Returns:
            Float threat score (0-100)
        """
        return self._global_threat_score

    def get_stats(self):
        """
        Get suspicious activity detection statistics.

        Returns:
            Dict with detection counts and current threat score
        """
        with self._lock:
            return dict(self._stats)

    def cleanup(self):
        """
        Reset per-IP counters and clean up expired tracking data.
        Should be called periodically (e.g., every 60 seconds).
        """
        now = time.time()

        with self._lock:
            # Reset per-IP counters (they accumulate over time)
            self._per_ip_count.clear()
            self._per_ip_destinations.clear()

            # Clean expired packet timestamp records
            cutoff = now - EXCESSIVE_PACKET_WINDOW
            expired = []
            for ip in list(self._per_ip_packets.keys()):
                # Remove old timestamps
                while (self._per_ip_packets[ip] and
                       self._per_ip_packets[ip][0] < cutoff):
                    self._per_ip_packets[ip].popleft()
                if not self._per_ip_packets[ip]:
                    expired.append(ip)

            for ip in expired:
                del self._per_ip_packets[ip]

            # Clean cooldown records
            cooldown_cutoff = now - self._alert_cooldown * 2
            self._alerted_ips = {
                k: v for k, v in self._alerted_ips.items()
                if v > cooldown_cutoff
            }
