# detection_engine/basic_detection.py

import os
import pandas as pd
from log_reader import load_logs

# -------------------------------
# 1️⃣ Build the absolute path to sample_logs.csv
# -------------------------------
current_dir = os.path.dirname(os.path.abspath(__file__))
csv_path = os.path.join(current_dir, "../data/sample_logs.csv.txt")  # go up one folder and into data

# -------------------------------
# 2️⃣ Load logs
# -------------------------------
df = load_logs(csv_path)

# -------------------------------
# 3️⃣ Suspicious Detection Rules
# -------------------------------
def detect_suspicious(df):
    df["hour"] = df["timestamp"].dt.hour
    
    # Rule 1: Login before 6 AM
    df["early_login"] = (df["event_type"] == "login") & (df["hour"] < 6)
    
    # Rule 2: Failed login attempts
    df["failed_login"] = (df["event_type"] == "login") & (df["status"] == "failed")
    
    # Rule 3: Suspicious process
    df["suspicious_process"] = df["process"].isin(["powershell.exe", "cmd.exe"])
    
    # Combine rules
    df["suspicious"] = df[["early_login", "failed_login", "suspicious_process"]].any(axis=1)
    
    return df

df = detect_suspicious(df)

# -------------------------------
# 4️⃣ Save processed logs
# -------------------------------
processed_path = os.path.join(current_dir, "../data/processed_logs.csv")
df.to_csv(processed_path, index=False)

# -------------------------------
# 5️⃣ Print results
# -------------------------------
print("✅ Suspicious Detection Completed!")
print(df)
print(f"\nProcessed logs saved at: {processed_path}")

