# detection_engine/phase5_dashboard.py

import os
import pandas as pd
import streamlit as st

# -------------------------------
# 1️⃣ Load final mapped alerts
# -------------------------------
current_dir = os.path.dirname(os.path.abspath(__file__))
mapped_path = os.path.join(current_dir, "../data/mapped_alerts.csv")
df = pd.read_csv(mapped_path)

# -------------------------------
# 2️⃣ Streamlit page setup
# -------------------------------
st.set_page_config(page_title="Mini-SIEM Dashboard", layout="wide")
st.title("🛡️ Mini-SIEM Dashboard")

# -------------------------------
# 3️⃣ Filters
# -------------------------------
risk_filter = st.multiselect(
    "Select Risk Level",
    options=df["risk_level"].unique(),
    default=df["risk_level"].unique()
)

user_filter = st.multiselect(
    "Select User",
    options=df["user"].unique(),
    default=df["user"].unique()
)

filtered_df = df[
    (df["risk_level"].isin(risk_filter)) &
    (df["user"].isin(user_filter))
]

# -------------------------------
# 4️⃣ Summary Metrics
# -------------------------------
st.subheader("Summary Metrics")
st.write("Total Logs:", len(filtered_df))
st.write("High Risk Logs:", len(filtered_df[filtered_df["risk_level"]=="High"]))
st.write("Medium Risk Logs:", len(filtered_df[filtered_df["risk_level"]=="Medium"]))
st.write("Low Risk Logs:", len(filtered_df[filtered_df["risk_level"]=="Low"]))

# -------------------------------
# 5️⃣ Display Logs Table
# -------------------------------
st.subheader("Filtered Logs")
st.dataframe(filtered_df)

# -------------------------------
# 6️⃣ Visualization Charts
# -------------------------------
st.subheader("Risk Level Distribution")
st.bar_chart(filtered_df["risk_level"].value_counts())

st.subheader("AI vs Rule-Based Suspicious Logs")
st.bar_chart({
    "Rule-Based Suspicious": filtered_df["suspicious"].sum(),
    "AI-Based Suspicious": filtered_df["ai_suspicious"].sum()
})

st.subheader("MITRE Tactics Count")
st.bar_chart(filtered_df["mitre_tactics"].value_counts())