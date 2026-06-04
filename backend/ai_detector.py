"""
NetworkVision - AI Anomaly Detection (MODULE 6)
==================================================
Machine learning-based anomaly detection using Isolation Forest
to identify abnormal network traffic patterns.

Purpose:
    - Learn normal traffic patterns from baseline data
    - Detect abnormal traffic behavior in real-time
    - Generate anomaly alerts with threat scores
    - Classify traffic as Normal, Suspicious, or Malicious
    - Persist trained model for reuse across restarts

Features Used for Training/Prediction:
    1. packet_rate     — Packets per second in current window
    2. connection_rate  — New connections per second
    3. unique_ip_count  — Unique IP addresses seen in window
    4. unique_port_count — Unique destination ports seen in window
    5. avg_packet_size  — Mean packet size in window

Model:
    Isolation Forest (scikit-learn)
    - Unsupervised: no labeled data required
    - Isolates anomalies by random partitioning
    - contamination=0.1 (expect ~10% anomalous traffic)
    - n_estimators=100 (100 isolation trees)

Classification Output:
    0–30:  Normal
    31–70: Suspicious
    71–100: Malicious

Auto-Training:
    Collects baseline samples during initial period.
    Trains automatically after AI_MIN_SAMPLES collected.
    Can be retrained on demand.
"""

import threading
import os
import json
import numpy as np
from datetime import datetime
from collections import deque

from config import (
    AI_MODEL_PATH, AI_SCALER_PATH, AI_CONTAMINATION,
    AI_N_ESTIMATORS, AI_MIN_SAMPLES,
    THREAT_SCORE_NORMAL, THREAT_SCORE_SUSPICIOUS
)
from backend.logger import get_system_logger
from backend.alert_manager import alert_manager
from backend import database as db

logger = get_system_logger('AIDetector')

# Import ML libraries
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    import joblib
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    logger.warning('scikit-learn not available — AI detection disabled')


class AIDetector:
    """
    AI-based anomaly detection engine using Isolation Forest.

    Collects traffic feature samples, trains a model on baseline data,
    and classifies new traffic windows as Normal/Suspicious/Malicious
    with a threat score from 0-100.

    Attributes:
        _model: Trained IsolationForest instance (or None)
        _scaler: StandardScaler for feature normalization
        _training_data: Collected baseline feature samples
        _is_trained: Whether the model has been trained
        _lock: Thread lock for model access safety
    """

    # Feature names in order
    FEATURE_NAMES = [
        'packet_rate',
        'connection_rate',
        'unique_ip_count',
        'unique_port_count',
        'avg_packet_size'
    ]

    def __init__(self):
        """Initialize the AIDetector and attempt to load a saved model."""
        self._model = None
        self._scaler = None
        self._training_data = []
        self._is_trained = False
        self._lock = threading.Lock()

        # Detection history
        self._history = deque(maxlen=100)

        # Statistics
        self._stats = {
            'status': 'disabled' if not ML_AVAILABLE else 'collecting',
            'samples_collected': 0,
            'samples_needed': AI_MIN_SAMPLES,
            'predictions_made': 0,
            'anomalies_detected': 0,
            'last_prediction': None,
            'model_loaded': False
        }

        # Try to load existing model
        if ML_AVAILABLE:
            self._load_model()

        logger.info(
            'AIDetector initialized (ML available: %s, trained: %s)',
            ML_AVAILABLE, self._is_trained
        )

    def collect_sample(self, features):
        """
        Collect a feature sample for training data.
        Samples are collected during the baseline period before training.

        Args:
            features: Dict with keys matching FEATURE_NAMES

        Returns:
            True if enough samples collected and training triggered
        """
        if not ML_AVAILABLE:
            return False

        feature_vector = self._features_to_vector(features)
        if feature_vector is None:
            return False

        with self._lock:
            self._training_data.append(feature_vector)
            self._stats['samples_collected'] = len(self._training_data)

            # Auto-train when enough samples collected
            if (not self._is_trained and
                    len(self._training_data) >= AI_MIN_SAMPLES):
                logger.info(
                    'Collected %d samples — initiating auto-training',
                    len(self._training_data)
                )
                self._train_model()
                return True

        return False

    def predict(self, features):
        """
        Predict whether current traffic features indicate an anomaly.

        Args:
            features: Dict with keys matching FEATURE_NAMES:
                       packet_rate, connection_rate, unique_ip_count,
                       unique_port_count, avg_packet_size

        Returns:
            Dict with:
                - classification: 'Normal', 'Suspicious', or 'Malicious'
                - threat_score: Float 0-100
                - is_anomaly: Boolean
                - features: Input features dict
                - timestamp: ISO timestamp
            Returns None if model not trained or ML unavailable
        """
        if not ML_AVAILABLE or not self._is_trained:
            # Still collect samples if not trained
            self.collect_sample(features)
            return None

        # Bypass prediction if there's no traffic (packet rate is 0)
        # This prevents false anomalies when the network is quiet/idle.
        if float(features.get('packet_rate', 0.0)) == 0.0:
            result = {
                'classification': 'Normal',
                'threat_score': 0.0,
                'is_anomaly': False,
                'decision_score': 0.5,
                'features': features,
                'timestamp': datetime.now().isoformat()
            }
            with self._lock:
                self._stats['predictions_made'] += 1
                self._stats['last_prediction'] = result
                self._history.append(result)
                self._store_result(result)
            return result

        feature_vector = self._features_to_vector(features)
        if feature_vector is None:
            return None

        with self._lock:
            try:
                # Reshape for single sample prediction
                X = np.array([feature_vector])

                # Scale features
                X_scaled = self._scaler.transform(X)

                # Get anomaly score (-1 for anomaly, 1 for normal)
                prediction = self._model.predict(X_scaled)[0]

                # Get decision function score (lower = more anomalous)
                decision_score = self._model.decision_function(X_scaled)[0]

                # Convert to threat score (0-100)
                # decision_function returns negative for anomalies
                # Typical range is roughly [-0.5, 0.5]
                # Map to [0, 100] where higher = more threatening
                threat_score = self._decision_to_threat_score(decision_score)

                # Classify based on threat score
                classification = self._classify(threat_score)
                is_anomaly = prediction == -1

                result = {
                    'classification': classification,
                    'threat_score': round(threat_score, 1),
                    'is_anomaly': is_anomaly,
                    'decision_score': round(float(decision_score), 4),
                    'features': features,
                    'timestamp': datetime.now().isoformat()
                }

                # Update stats
                self._stats['predictions_made'] += 1
                self._stats['last_prediction'] = result
                if is_anomaly:
                    self._stats['anomalies_detected'] += 1

                # Add to history
                self._history.append(result)

                # Store in database
                self._store_result(result)

                # Also continue collecting samples for potential retraining
                self._training_data.append(feature_vector)
                if len(self._training_data) > AI_MIN_SAMPLES * 10:
                    self._training_data = self._training_data[-AI_MIN_SAMPLES * 5:]

                return result

            except Exception as e:
                logger.error('Prediction error: %s', str(e))
                return None

    def train(self, data=None):
        """
        Train or retrain the Isolation Forest model.

        Args:
            data: Optional list of feature vectors. If None, uses
                  collected training data.

        Returns:
            True if training successful, False otherwise
        """
        if not ML_AVAILABLE:
            logger.error('Cannot train: scikit-learn not available')
            return False

        with self._lock:
            if data:
                self._training_data = data
            return self._train_model()

    def _train_model(self):
        """
        Internal method to train the Isolation Forest model.
        Must be called with self._lock held.

        Returns:
            True if training successful
        """
        if len(self._training_data) < 10:
            logger.warning('Not enough training data (%d samples)',
                           len(self._training_data))
            return False

        try:
            X = np.array(self._training_data)

            # Feature scaling
            self._scaler = StandardScaler()
            X_scaled = self._scaler.fit_transform(X)

            # Train Isolation Forest
            self._model = IsolationForest(
                contamination=AI_CONTAMINATION,
                n_estimators=AI_N_ESTIMATORS,
                max_samples='auto',
                random_state=42,
                n_jobs=-1
            )
            self._model.fit(X_scaled)

            self._is_trained = True
            self._stats['status'] = 'active'
            self._stats['model_loaded'] = True

            # Save model to disk
            self._save_model()

            logger.info(
                'AI model trained successfully on %d samples '
                '(contamination=%.2f, estimators=%d)',
                len(self._training_data), AI_CONTAMINATION, AI_N_ESTIMATORS
            )
            return True

        except Exception as e:
            logger.error('Training failed: %s', str(e))
            self._stats['status'] = 'error'
            return False

    def _save_model(self):
        """Save the trained model and scaler to disk."""
        try:
            os.makedirs(os.path.dirname(AI_MODEL_PATH), exist_ok=True)
            joblib.dump(self._model, AI_MODEL_PATH)
            joblib.dump(self._scaler, AI_SCALER_PATH)
            logger.info('AI model saved to %s', AI_MODEL_PATH)
        except Exception as e:
            logger.error('Failed to save model: %s', str(e))

    def _load_model(self):
        """Load a previously trained model from disk."""
        try:
            if os.path.exists(AI_MODEL_PATH) and os.path.exists(AI_SCALER_PATH):
                self._model = joblib.load(AI_MODEL_PATH)
                self._scaler = joblib.load(AI_SCALER_PATH)
                self._is_trained = True
                self._stats['status'] = 'active'
                self._stats['model_loaded'] = True
                logger.info('AI model loaded from %s', AI_MODEL_PATH)
            else:
                logger.info('No saved model found — will train from scratch')
        except Exception as e:
            logger.error('Failed to load model: %s', str(e))

    @staticmethod
    def _decision_to_threat_score(decision_score):
        """
        Convert Isolation Forest decision function score to a 0-100 threat score.

        The decision function returns:
        - Positive values for normal (inlier) samples
        - Negative values for anomalous (outlier) samples
        - 0 is the threshold (at contamination boundary)

        Mapping:
        - decision_score >= 0   → threat_score 0–30 (Normal)
        - decision_score == 0   → threat_score = 30 (boundary)
        - decision_score < 0    → threat_score 30–100 (Suspicious/Malicious)

        Args:
            decision_score: Float from IsolationForest.decision_function()

        Returns:
            Float threat score (0-100)
        """
        if decision_score >= 0:
            # Normal range: map [0, +inf) → [30, 0]
            # Clamp at 0.5 for scaling purposes
            clamped = min(decision_score, 0.5)
            threat_score = 30.0 * (1.0 - clamped / 0.5)
        else:
            # Anomalous range: map (-inf, 0) → [30, 100]
            # Clamp at -0.5 for scaling purposes
            clamped = max(decision_score, -0.5)
            threat_score = 30.0 + 70.0 * (abs(clamped) / 0.5)

        return max(0.0, min(100.0, threat_score))

    @staticmethod
    def _classify(threat_score):
        """
        Classify threat score into category.

        Args:
            threat_score: Float 0-100

        Returns:
            String: 'Normal', 'Suspicious', or 'Malicious'
        """
        if threat_score <= THREAT_SCORE_NORMAL:
            return 'Normal'
        elif threat_score <= THREAT_SCORE_SUSPICIOUS:
            return 'Suspicious'
        else:
            return 'Malicious'

    def _store_result(self, result):
        """
        Store anomaly detection result in the database.

        Args:
            result: Dict from predict() method
        """
        try:
            db.insert_anomaly({
                'timestamp': result['timestamp'],
                'threat_score': result['threat_score'],
                'classification': result['classification'],
                'features_json': json.dumps(result.get('features', {})),
                'details': (
                    f"Decision score: {result.get('decision_score', 'N/A')}, "
                    f"Anomaly: {result.get('is_anomaly', False)}"
                )
            })
        except Exception as e:
            logger.error('Failed to store anomaly result: %s', str(e))

    @staticmethod
    def _features_to_vector(features):
        """
        Convert a features dict to a numeric vector in the correct order.

        Args:
            features: Dict with feature name keys

        Returns:
            List of float values, or None if invalid
        """
        try:
            return [
                float(features.get('packet_rate', 0)),
                float(features.get('connection_rate', 0)),
                float(features.get('unique_ip_count', 0)),
                float(features.get('unique_port_count', 0)),
                float(features.get('avg_packet_size', 0))
            ]
        except (ValueError, TypeError) as e:
            logger.error('Invalid feature data: %s', str(e))
            return None

    def get_status(self):
        """
        Get AI detector status and statistics.

        Returns:
            Dict with model status, sample counts, prediction stats
        """
        with self._lock:
            status = dict(self._stats)
            status['is_trained'] = bool(self._is_trained)
            status['ml_available'] = bool(ML_AVAILABLE)
            status['feature_names'] = list(self.FEATURE_NAMES)
            status['history_size'] = len(self._history)
            # Convert numpy types in last_prediction to native Python
            if status.get('last_prediction'):
                lp = {}
                for k, v in status['last_prediction'].items():
                    if hasattr(v, 'item'):  # numpy scalar
                        lp[k] = v.item()
                    else:
                        lp[k] = v
                status['last_prediction'] = lp
            # Ensure bool types for model_loaded
            status['model_loaded'] = bool(status.get('model_loaded', False))
            return status

    def get_history(self, limit=50):
        """
        Get recent prediction history.

        Args:
            limit: Max number of results to return

        Returns:
            List of prediction result dicts (most recent first)
        """
        with self._lock:
            history = list(self._history)
            return list(reversed(history[-limit:]))

    def retrain_from_db(self):
        """
        Retrain the AI model using historical traffic logs stored in the database.
        Allows the system to adapt to the user's specific network baseline.

        Returns:
            True if retraining was successful, False otherwise
        """
        if not ML_AVAILABLE:
            logger.error('Cannot retrain: scikit-learn not available')
            return False

        try:
            logger.info('Starting AI model retraining from database logs...')
            packets = []
            with db.get_db_connection() as conn:
                cursor = conn.execute(
                    "SELECT timestamp, src_ip, dst_ip, dst_port, packet_size "
                    "FROM traffic_logs ORDER BY id DESC LIMIT 10000"
                )
                for row in cursor.fetchall():
                    try:
                        ts_float = datetime.fromisoformat(row['timestamp']).timestamp()
                        packets.append({
                            'ts': ts_float,
                            'src_ip': row['src_ip'],
                            'dst_ip': row['dst_ip'],
                            'dst_port': row['dst_port'],
                            'packet_size': row['packet_size']
                        })
                    except Exception:
                        continue

            if not packets:
                logger.warning('No packet logs found in database for AI retraining.')
                return False

            # Sort packets chronologically
            packets.sort(key=lambda x: x['ts'])
            min_time = packets[0]['ts']
            max_time = packets[-1]['ts']
            duration = max_time - min_time

            logger.info('Loaded %d packets spanning %.1f seconds from database', len(packets), duration)

            if duration < 120:
                logger.warning('Traffic log duration too short (%.1f s) for training baseline. Need at least 120s.', duration)
                return False

            # Generate sliding window samples (60s window, 2s step)
            window_size = 60
            step_size = 2
            samples = []

            w_start = min_time
            w_end = w_start + window_size

            while w_end <= max_time:
                win_pkts = [p for p in packets if w_start <= p['ts'] <= w_end]
                
                if win_pkts:
                    packet_count = len(win_pkts)
                    packet_rate = packet_count / float(window_size)
                    
                    ips = set()
                    ports = set()
                    connections = set()
                    total_size = 0
                    
                    for p in win_pkts:
                        src = p['src_ip']
                        dst = p['dst_ip']
                        dp = p['dst_port']
                        ips.add(src)
                        ips.add(dst)
                        if dp is not None:
                            ports.add(dp)
                            connections.add((src, dst, dp))
                        total_size += p['packet_size']
                    
                    connection_rate = len(connections) / float(window_size)
                    avg_size = total_size / max(packet_count, 1)
                    
                    samples.append([
                        packet_rate,
                        connection_rate,
                        float(len(ips)),
                        float(len(ports)),
                        avg_size
                    ])
                
                w_start += step_size
                w_end += step_size

            logger.info('Generated %d training samples from database packets', len(samples))

            if len(samples) < 30:
                logger.warning('Not enough training samples (%d) generated from database logs. Need at least 30.', len(samples))
                return False

            X = np.array(samples)
            
            with self._lock:
                self._scaler = StandardScaler()
                X_scaled = self._scaler.fit_transform(X)

                self._model = IsolationForest(
                    contamination=AI_CONTAMINATION,
                    n_estimators=AI_N_ESTIMATORS,
                    max_samples='auto',
                    random_state=42,
                    n_jobs=-1
                )
                self._model.fit(X_scaled)

                self._is_trained = True
                self._stats['status'] = 'active'
                self._stats['model_loaded'] = True
                self._training_data = samples
                self._stats['samples_collected'] = len(self._training_data)

                self._save_model()

            logger.info('AI model retrained successfully on %d database samples!', len(samples))
            return True

        except Exception as e:
            logger.error('Database retraining failed: %s', str(e))
            return False
