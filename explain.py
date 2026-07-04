import pandas as pd
import joblib
import shap
import matplotlib.pyplot as plt
from sklearn.preprocessing import LabelEncoder

print("========================================")
print(" AI Intrusion Detection System (XAI)")
print("========================================")

# -----------------------------
# Load trained model
# -----------------------------
print("\nLoading trained model...")
model = joblib.load("ids_model.pkl")

# -----------------------------
# Load dataset
# -----------------------------
print("Loading dataset...")
data = pd.read_csv("dataset/KDDTrain+.txt", header=None)

# Feature names (NSL-KDD)
feature_names = [
    "duration","protocol_type","service","flag","src_bytes",
    "dst_bytes","land","wrong_fragment","urgent","hot",
    "num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files",
    "num_outbound_cmds","is_host_login","is_guest_login",
    "count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "difficulty_level"
]

# Features only
X = data.iloc[:, :-1].copy()
X.columns = feature_names

print("Encoding categorical features...")

# Encode categorical columns
for col in X.select_dtypes(include=["object", "string"]).columns:
    encoder = LabelEncoder()
    X[col] = encoder.fit_transform(X[col].astype(str))

# Small sample for faster SHAP
X_sample = X.iloc[:20]

print("Creating SHAP TreeExplainer...")
explainer = shap.TreeExplainer(model)

print("Calculating SHAP values...")
shap_values = explainer.shap_values(X_sample)

print("Generating Summary Plot...")

# -----------------------------
# Summary Plot
# -----------------------------
plt.figure(figsize=(12,8))

if isinstance(shap_values, list):
    shap.summary_plot(
        shap_values[0],
        X_sample,
        feature_names=X_sample.columns,
        show=False
    )
else:
    shap.summary_plot(
        shap_values,
        X_sample,
        feature_names=X_sample.columns,
        show=False
    )

plt.tight_layout()
plt.savefig("shap_summary.png", dpi=300)
plt.show()

print("Summary Plot saved as shap_summary.png")

# -----------------------------
# Bar Plot
# -----------------------------
print("Generating Feature Importance Plot...")

plt.figure(figsize=(10,6))

if isinstance(shap_values, list):
    shap.summary_plot(
        shap_values[0],
        X_sample,
        feature_names=X_sample.columns,
        plot_type="bar",
        show=False
    )
else:
    shap.summary_plot(
        shap_values,
        X_sample,
        feature_names=X_sample.columns,
        plot_type="bar",
        show=False
    )

plt.tight_layout()
plt.savefig("feature_importance.png", dpi=300)
plt.show()

print("Feature Importance Plot saved as feature_importance.png")

print("\n========================================")
print(" Explainable AI Completed Successfully!")
print("========================================")