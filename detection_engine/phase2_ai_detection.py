# detection_engine/phase2_ai_detection.py

import os
import pandas as pd
from sklearn.ensemble import IsolationForest

# -------------------------------
# 1️⃣ Load processed logs from Phase 1
# -------------------------------
current_dir = os.path.dirname(os.path.abspath(__file__))
processed_path = os.path.join(current_dir, "../data/processed_logs.csv")
df = pd.read_csv(processed_path)

# -------------------------------
# 2️⃣ Feature Engineering for AI
# -------------------------------
# Convert boolean columns to numeric for Isolation Forest
df["failed_login_num"] = df["failed_login"].astype(int)
df["early_login_num"] = df["early_login"].astype(int)
df["suspicious_process_num"] = df["suspicious_process"].astype(int)

# Use relevant features
features = df[["hour", "failed_login_num", "early_login_num", "suspicious_process_num"]]

# -------------------------------
# 3️⃣ Train Isolation Forest
# -------------------------------
iso_forest = IsolationForest(
    n_estimators=100,
    contamination=0.2,  # estimated fraction of anomalies
    random_state=42
)

iso_forest.fit(features)

# -------------------------------
# 4️⃣ Predict anomalies
# -------------------------------
# -1 → anomaly, 1 → normal
df["ai_anomaly"] = iso_forest.predict(features)
df["ai_suspicious"] = df["ai_anomaly"] == -1

# -------------------------------
# 5️⃣ Save enhanced logs
# -------------------------------
ai_output_path = os.path.join(current_dir, "../data/processed_logs_ai.csv")
df.to_csv(ai_output_path, index=False)

# -------------------------------
# 6️⃣ Print summary
# -------------------------------
print("✅ AI Anomaly Detection Completed!")
print(df[["timestamp", "user", "event_type", "ai_suspicious"]])
print(f"\nEnhanced logs saved at: {ai_output_path}")