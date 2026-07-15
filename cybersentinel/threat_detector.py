"""
CyberSentinel AI - Threat Detection Module
Machine learning-based anomaly detection for network traffic.

Uses an Isolation Forest as the primary detector. An optional LSTM
sequence model can be built when TensorFlow is installed, but TensorFlow
is NOT required for the core pipeline.
"""

import logging
import pickle
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

FEATURE_COLUMNS = [
    "packet_size",
    "protocol_type",
    "duration",
    "src_bytes",
    "dst_bytes",
    "flow_duration",
    "inter_packet_time",
    "packet_rate",
]


class ThreatDetectionEngine:
    """Anomaly-based threat detection engine.

    Train on a baseline of normal traffic with :meth:`train`, then score
    new traffic with :meth:`detect_anomalies`.
    """

    def __init__(self, contamination=0.1, threat_threshold=0.5):
        self.isolation_forest = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100,
        )
        self.scaler = StandardScaler()
        self.threat_threshold = threat_threshold
        self.is_trained = False
        self.lstm_model = None

    # ------------------------------------------------------------------
    # Data preparation
    # ------------------------------------------------------------------
    def _extract_features(self, network_data: pd.DataFrame) -> pd.DataFrame:
        """Select and clean the numeric feature columns used by the models."""
        missing = [c for c in FEATURE_COLUMNS if c not in network_data.columns]
        if missing:
            raise ValueError(f"network data is missing feature columns: {missing}")
        return network_data[FEATURE_COLUMNS].fillna(0)

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def train(self, normal_traffic_data: pd.DataFrame) -> bool:
        """Fit the scaler and Isolation Forest on baseline (normal) traffic."""
        try:
            features = self._extract_features(normal_traffic_data)
            scaled = self.scaler.fit_transform(features)
            self.isolation_forest.fit(scaled)
            self.is_trained = True
            logger.info("Isolation Forest trained on %d samples", len(features))
            return True
        except Exception as exc:
            logger.error("Training failed: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------
    def detect_anomalies(self, network_data: pd.DataFrame) -> list:
        """Score traffic and return a list of detected threats.

        The scaler fitted during training is reused here (transform only),
        so scores are comparable to the training baseline.
        """
        if not self.is_trained:
            raise RuntimeError("Engine is not trained. Call train() first.")

        results = []
        features = self._extract_features(network_data)
        scaled = self.scaler.transform(features)

        predictions = self.isolation_forest.predict(scaled)
        scores = self.isolation_forest.decision_function(scaled)

        for i, (prediction, score) in enumerate(zip(predictions, scores)):
            if prediction != -1:  # -1 indicates an anomaly
                continue

            row = network_data.iloc[i]
            # Isolation Forest decision scores cluster in roughly [-0.3, 0.3];
            # scale so strong outliers map to high confidence.
            confidence = float(min(abs(score) * 5, 1.0))
            threat_type = self.classify_threat_type(row)

            results.append(
                {
                    "timestamp": datetime.now().isoformat(),
                    "threat_id": f"TH{i + 1:03d}",
                    "threat_detected": True,
                    "confidence": confidence,
                    "threat_type": threat_type,
                    "source_ip": row.get("src_ip", "unknown"),
                    "destination_ip": row.get("dst_ip", "unknown"),
                    "ml_model": "Isolation Forest",
                    "severity": self.calculate_severity(confidence, threat_type),
                }
            )

        return results

    def classify_threat_type(self, network_sample) -> str:
        """Rule-based classification of an anomalous traffic sample."""
        packet_rate = network_sample.get("packet_rate", 0)
        packet_size = network_sample.get("packet_size", 0)
        duration = network_sample.get("duration", 0)
        payload = str(network_sample.get("payload", "")).lower()

        if packet_rate > 1000:
            return "DDoS Attack"
        if packet_size < 64 and duration > 300:
            return "Port Scanning"
        if "malware" in payload:
            return "Malware Communication"
        if "phish" in payload:
            return "Phishing Campaign"
        return "Unknown Anomaly"

    def calculate_severity(self, confidence: float, threat_type: str) -> str:
        base_severity = {
            "DDoS Attack": 0.8,
            "Malware Communication": 0.9,
            "Phishing Campaign": 0.6,
            "Port Scanning": 0.4,
            "Unknown Anomaly": 0.5,
        }.get(threat_type, 0.5)

        adjusted = base_severity * confidence
        if adjusted >= 0.8:
            return "Critical"
        if adjusted >= 0.6:
            return "High"
        if adjusted >= 0.4:
            return "Medium"
        return "Low"

    # ------------------------------------------------------------------
    # Optional LSTM (requires TensorFlow)
    # ------------------------------------------------------------------
    def build_lstm_model(self, input_shape):
        """Build an LSTM sequence model. Requires TensorFlow to be installed."""
        try:
            from tensorflow.keras.layers import LSTM, Dense, Dropout
            from tensorflow.keras.models import Sequential
        except ImportError:
            logger.warning("TensorFlow not installed; skipping LSTM model")
            return False

        model = Sequential(
            [
                LSTM(128, return_sequences=True, input_shape=input_shape),
                Dropout(0.2),
                LSTM(64, return_sequences=False),
                Dropout(0.2),
                Dense(32, activation="relu"),
                Dense(1, activation="sigmoid"),
            ]
        )
        model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
        self.lstm_model = model
        logger.info("LSTM model built")
        return True

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save_model(self, filepath: str) -> bool:
        try:
            with open(filepath, "wb") as f:
                pickle.dump(
                    {
                        "isolation_forest": self.isolation_forest,
                        "scaler": self.scaler,
                        "threshold": self.threat_threshold,
                        "is_trained": self.is_trained,
                    },
                    f,
                )
            logger.info("Model saved to %s", filepath)
            return True
        except Exception as exc:
            logger.error("Error saving model: %s", exc)
            return False

    def load_model(self, filepath: str) -> bool:
        try:
            with open(filepath, "rb") as f:
                data = pickle.load(f)
            self.isolation_forest = data["isolation_forest"]
            self.scaler = data["scaler"]
            self.threat_threshold = data["threshold"]
            self.is_trained = data.get("is_trained", True)
            logger.info("Model loaded from %s", filepath)
            return True
        except Exception as exc:
            logger.error("Error loading model: %s", exc)
            return False


def generate_sample_traffic(n_normal=200, n_attacks=10, seed=42) -> pd.DataFrame:
    """Generate a synthetic traffic dataset with a small number of attacks.

    Used by the demo pipeline and tests so the project runs without a
    packet-capture setup.
    """
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame(
        {
            "packet_size": rng.normal(800, 200, n_normal).clip(64, 1500),
            "protocol_type": rng.integers(1, 4, n_normal),
            "duration": rng.exponential(2.0, n_normal),
            "src_bytes": rng.normal(2048, 512, n_normal).clip(0),
            "dst_bytes": rng.normal(1024, 256, n_normal).clip(0),
            "flow_duration": rng.exponential(3.0, n_normal),
            "inter_packet_time": rng.exponential(0.05, n_normal),
            "packet_rate": rng.normal(100, 30, n_normal).clip(1),
            "src_ip": [f"192.168.1.{rng.integers(2, 254)}" for _ in range(n_normal)],
            "dst_ip": ["8.8.8.8"] * n_normal,
        }
    )

    attacks = pd.DataFrame(
        {
            "packet_size": rng.choice([32, 40, 48], n_attacks),
            "protocol_type": rng.integers(1, 4, n_attacks),
            "duration": rng.normal(400, 50, n_attacks),
            "src_bytes": rng.normal(60000, 10000, n_attacks),
            "dst_bytes": rng.normal(100, 50, n_attacks).clip(0),
            "flow_duration": rng.normal(500, 60, n_attacks),
            "inter_packet_time": rng.exponential(0.0005, n_attacks),
            "packet_rate": rng.normal(5000, 1000, n_attacks).clip(1500),
            "src_ip": [f"185.220.101.{rng.integers(2, 254)}" for _ in range(n_attacks)],
            "dst_ip": [f"192.168.1.{rng.integers(2, 254)}" for _ in range(n_attacks)],
        }
    )

    return pd.concat([normal, attacks], ignore_index=True)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    detector = ThreatDetectionEngine()
    traffic = generate_sample_traffic()

    # Train on the normal portion only, then score everything.
    detector.train(traffic.iloc[:200])
    threats = detector.detect_anomalies(traffic)

    print("\n=== CyberSentinel AI Threat Detection Results ===")
    print(f"Analyzed {len(traffic)} flows, flagged {len(threats)} anomalies\n")
    for threat in threats[:10]:
        print(
            f"{threat['threat_id']}  {threat['threat_type']:<22} "
            f"severity={threat['severity']:<8} confidence={threat['confidence']:.2f} "
            f"src={threat['source_ip']}"
        )
