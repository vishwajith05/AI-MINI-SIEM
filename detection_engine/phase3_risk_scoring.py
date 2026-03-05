# detection_engine/phase3_risk_scoring.py

import os
import pandas as pd

# -------------------------------
# 1️⃣ Load Phase 2 enhanced logs
# -------------------------------
current_dir = os.path.dirname(os.path.abspath(__file__))
ai_logs_path = os.path.join(current_dir, "../data/processed_logs_ai.csv")
df = pd.read_csv(ai_logs_path)

# -------------------------------
# 2️⃣ Assign risk points
# -------------------------------
df["risk_score"] = (
    df["early_login"].astype(int) * 1 +
    df["failed_login"].astype(int) * 2 +
    df["suspicious_process"].astype(int) * 2 +
    df["ai_suspicious"].astype(int) * 3
)

# -------------------------------
# 3️⃣ Categorize risk
# -------------------------------
def categorize_risk(score):
    if score >= 5:
        return "High"
    elif score >= 3:
        return "Medium"
    else:
        return "Low"

df["risk_level"] = df["risk_score"].apply(categorize_risk)

# -------------------------------
# 4️⃣ Save risk scored logs
# -------------------------------
risk_output_path = os.path.join(current_dir, "../data/risk_scored_logs.csv")
df.to_csv(risk_output_path, index=False)

# -------------------------------
# 5️⃣ Print summary
# -------------------------------
print("✅ Risk Scoring Completed!")
print(df[["timestamp", "user", "event_type", "risk_score", "risk_level"]])
print(f"\nRisk scored logs saved at: {risk_output_path}")