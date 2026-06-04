"""
NetworkVision - AI Model Training Script
==========================================
Trains the Isolation Forest anomaly detection model using
the labeled CSV dataset from dataset/network_traffic_data.csv.

This script:
    1. Loads the CSV dataset
    2. Splits into training (normal only) and test sets
    3. Trains the Isolation Forest on normal baseline data
    4. Validates accuracy on held-out normal + attack samples
    5. Saves the trained model to models/anomaly_model.pkl

Dataset format (CSV columns):
    sample_id, timestamp, packet_rate, connection_rate,
    unique_ip_count, unique_port_count, avg_packet_size,
    label (0=Normal, 1=Attack), traffic_type

Usage:
    # First generate the dataset
    python generate_dataset.py

    # Then train the model
    python train_model.py
"""

import sys
import os
import csv
import random
import numpy as np

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.database import init_db
from backend.ai_detector import AIDetector
from backend.logger import get_system_logger

logger = get_system_logger('ModelTrainer')

# Dataset path
DATASET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset')
DATASET_FILE = os.path.join(DATASET_DIR, 'network_traffic_data.csv')

# Feature columns used by the model
FEATURE_COLS = [
    'packet_rate', 'connection_rate', 'unique_ip_count',
    'unique_port_count', 'avg_packet_size'
]


def load_dataset(filepath):
    """
    Load the labeled CSV dataset.

    Args:
        filepath: Path to CSV file

    Returns:
        Tuple of (normal_samples, attack_samples)
        Each sample is a dict with feature keys + 'label' + 'traffic_type'
    """
    normal_samples = []
    attack_samples = []

    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            sample = {
                'packet_rate': float(row['packet_rate']),
                'connection_rate': float(row['connection_rate']),
                'unique_ip_count': int(row['unique_ip_count']),
                'unique_port_count': int(row['unique_port_count']),
                'avg_packet_size': float(row['avg_packet_size']),
                'label': int(row['label']),
                'traffic_type': row['traffic_type']
            }

            if sample['label'] == 0:
                normal_samples.append(sample)
            else:
                attack_samples.append(sample)

    return normal_samples, attack_samples


def features_dict(sample):
    """Extract only the feature columns from a sample dict."""
    return {col: sample[col] for col in FEATURE_COLS}


def main():
    print()
    print('+' + '=' * 58 + '+')
    print('|        NetworkVision - AI Model Training                |')
    print('|   Isolation Forest Anomaly Detection Model              |')
    print('+' + '=' * 58 + '+')
    print()

    # ---- Check Dataset ----
    if not os.path.exists(DATASET_FILE):
        print(f'  [ERROR] Dataset not found: {DATASET_FILE}')
        print(f'  Run "python generate_dataset.py" first to create the dataset.')
        return False

    # Initialize database
    init_db()

    # ---- Step 1: Load Dataset ----
    print('[1/5] Loading dataset from CSV...')
    print(f'      File: {DATASET_FILE}')

    normal_samples, attack_samples = load_dataset(DATASET_FILE)
    total = len(normal_samples) + len(attack_samples)

    print(f'      Total samples loaded:  {total}')
    print(f'      Normal samples:        {len(normal_samples)} ({len(normal_samples)/total*100:.0f}%)')
    print(f'      Attack samples:        {len(attack_samples)} ({len(attack_samples)/total*100:.0f}%)')

    # Count attack sub-types
    attack_types = {}
    for s in attack_samples:
        base = s['traffic_type'].split('_')[1] if '_' in s['traffic_type'] else s['traffic_type']
        attack_types[base] = attack_types.get(base, 0) + 1
    for atype, count in sorted(attack_types.items()):
        print(f'        - {atype}: {count}')

    # ---- Step 2: Split Data ----
    print()
    print('[2/5] Splitting dataset...')

    # Shuffle normal samples
    random.shuffle(normal_samples)

    # Use 80% of normal for training, 20% for testing
    split_idx = int(len(normal_samples) * 0.8)
    train_normal = normal_samples[:split_idx]
    test_normal = normal_samples[split_idx:]

    # All attack samples go to test set (model trains on normal only)
    test_attack = attack_samples

    print(f'      Training set:  {len(train_normal)} normal samples')
    print(f'      Test set:      {len(test_normal)} normal + {len(test_attack)} attack = {len(test_normal) + len(test_attack)} total')

    # ---- Step 3: Train Model ----
    print()
    print('[3/5] Training Isolation Forest model...')
    print(f'      Algorithm:     Isolation Forest (unsupervised)')
    print(f'      Contamination: 0.1 (10% expected anomaly rate)')
    print(f'      Estimators:    100 trees')
    print(f'      Features:      {", ".join(FEATURE_COLS)}')

    detector = AIDetector()

    # Convert training samples to feature vectors and train on all of them
    train_vectors = [detector._features_to_vector(features_dict(sample)) for sample in train_normal]
    detector.train(train_vectors)

    status = detector.get_status()
    if status.get('is_trained'):
        print(f'      [OK] Model trained successfully on {len(train_vectors)} samples')
    else:
        print(f'      [FAIL] Training failed!')
        return False

    # ---- Step 4: Validate ----
    print()
    print('[4/5] Validating model accuracy...')

    # Test on normal samples (should classify as Normal)
    normal_correct = 0
    normal_total = len(test_normal)

    for sample in test_normal:
        result = detector.predict(features_dict(sample))
        if result and result['classification'] == 'Normal':
            normal_correct += 1

    normal_accuracy = normal_correct / normal_total * 100 if normal_total > 0 else 0
    print(f'      Normal traffic (true negatives):')
    print(f'        Correct: {normal_correct}/{normal_total} ({normal_accuracy:.1f}%)')

    # Test on attack samples (should classify as Suspicious or Malicious)
    attack_correct = 0
    attack_total = len(test_attack)
    attack_results = {'Suspicious': 0, 'Malicious': 0, 'Normal': 0}

    for sample in test_attack:
        result = detector.predict(features_dict(sample))
        if result:
            attack_results[result['classification']] = attack_results.get(result['classification'], 0) + 1
            if result['classification'] != 'Normal':
                attack_correct += 1

    attack_accuracy = attack_correct / attack_total * 100 if attack_total > 0 else 0
    print(f'      Attack traffic (true positives):')
    print(f'        Detected:  {attack_correct}/{attack_total} ({attack_accuracy:.1f}%)')
    print(f'        Breakdown: Suspicious={attack_results.get("Suspicious", 0)}, '
          f'Malicious={attack_results.get("Malicious", 0)}, '
          f'Missed={attack_results.get("Normal", 0)}')

    # Per attack-type accuracy
    print()
    print('      Per-attack-type detection rate:')
    type_results = {}
    for sample in test_attack:
        atype = sample['traffic_type']
        base = atype.rsplit('_', 1)[0] if atype.count('_') > 1 else atype
        if base not in type_results:
            type_results[base] = {'detected': 0, 'total': 0}
        type_results[base]['total'] += 1
        result = detector.predict(features_dict(sample))
        if result and result['classification'] != 'Normal':
            type_results[base]['detected'] += 1

    for atype, counts in sorted(type_results.items()):
        rate = counts['detected'] / counts['total'] * 100 if counts['total'] > 0 else 0
        bar = '#' * int(rate / 5) + '-' * (20 - int(rate / 5))
        print(f'        {atype:30s}  [{bar}] {rate:.0f}%')

    # Overall accuracy
    overall_correct = normal_correct + attack_correct
    overall_total = normal_total + attack_total
    overall_accuracy = overall_correct / overall_total * 100 if overall_total > 0 else 0

    # ---- Step 5: Summary ----
    print()
    print('[5/5] Training Summary')
    print()
    print('=' * 60)
    print('  MODEL TRAINING REPORT')
    print('=' * 60)

    final_status = detector.get_status()
    print(f'  Model status:         {final_status.get("status")}')
    print(f'  Training samples:     {len(train_normal)}')
    print(f'  Test samples:         {overall_total}')
    print(f'  Overall accuracy:     {overall_accuracy:.1f}%')
    print(f'  Normal accuracy:      {normal_accuracy:.1f}% (true negatives)')
    print(f'  Attack detection:     {attack_accuracy:.1f}% (true positives)')
    print(f'  Predictions made:     {final_status.get("predictions_made")}')
    print(f'  Anomalies found:      {final_status.get("anomalies_detected")}')

    # Check model file exists
    from config import AI_MODEL_PATH, AI_SCALER_PATH
    if os.path.exists(AI_MODEL_PATH):
        model_size = os.path.getsize(AI_MODEL_PATH)
        scaler_size = os.path.getsize(AI_SCALER_PATH) if os.path.exists(AI_SCALER_PATH) else 0
        print(f'  Model file:           {AI_MODEL_PATH} ({model_size:,} bytes)')
        print(f'  Scaler file:          {AI_SCALER_PATH} ({scaler_size:,} bytes)')
        print(f'  Dataset file:         {DATASET_FILE}')
        print()
        print('  [OK] Model trained, validated, and saved for production use!')
    else:
        print()
        print('  [FAIL] Model file not found - training may have failed')
        return False

    print()
    return True


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
