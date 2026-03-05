# detection_engine/phase4_mitre_mapping.py

import os
import pandas as pd

# -------------------------------
# 1️⃣ Load Phase 3 risk scored logs
# -------------------------------
current_dir = os.path.dirname(os.path.abspath(__file__))
risk_logs_path = os.path.join(current_dir, "../data/risk_scored_logs.csv")
df = pd.read_csv(risk_logs_path)

# -------------------------------
# 2️⃣ Define MITRE mapping rules
# -------------------------------
def map_mitre(row):
    tactics = []
    techniques = []
    
    if row["early_login"]:
        tactics.append("Initial Access")
        techniques.append("Valid Accounts (T1078)")
        
    if row["failed_login"]:
        tactics.append("Credential Access")
        techniques.append("Brute Force (T1110)")
        
    if row["suspicious_process"]:
        tactics.append("Execution")
        techniques.append("Command-Line Interface (T1059)")
    
    if row["ai_suspicious"]:
        tactics.append("Various")
        techniques.append("AI Anomaly Detected")
    
    return pd.Series({
        "mitre_tactics": ", ".join(tactics) if tactics else "None",
        "mitre_techniques": ", ".join(techniques) if techniques else "None"
    })

# -------------------------------
# 3️⃣ Apply MITRE mapping
# -------------------------------
df[["mitre_tactics", "mitre_techniques"]] = df.apply(map_mitre, axis=1)

# -------------------------------
# 4️⃣ Save mapped alerts
# -------------------------------
mapped_output_path = os.path.join(current_dir, "../data/mapped_alerts.csv")
df.to_csv(mapped_output_path, index=False)

# -------------------------------
# 5️⃣ Print summary
# -------------------------------
print("✅ MITRE ATT&CK Mapping Completed!")
print(df[["timestamp", "user", "event_type", "mitre_tactics", "mitre_techniques"]])
print(f"\nMapped alerts saved at: {mapped_output_path}")