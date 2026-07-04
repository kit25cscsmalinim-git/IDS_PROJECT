import pandas as pd
import joblib
import shap
from sklearn.preprocessing import LabelEncoder
import matplotlib.pyplot as plt

print("========================================")
print(" Explain Single Prediction")
print("========================================")

# Load trained model
print("Loading model...")
model = joblib.load("ids_model.pkl")

# Load dataset
print("Loading dataset...")
data = pd.read_csv("dataset/KDDTest+.txt", header=None)

# Feature names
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

# Encode categorical columns
for col in X.select_dtypes(include=['object', 'string']).columns:
    encoder = LabelEncoder()
    X[col] = encoder.fit_transform(X[col].astype(str))

# Select one packet
sample = X.iloc[[0]]

# Predict
prediction = model.predict(sample)

print("\nPrediction Class:", prediction[0])

# Explain prediction
print("Creating SHAP explanation...")

explainer = shap.Explainer(model.predict, X.iloc[:20])
shap_values = explainer(sample)

# Waterfall plot
shap.plots.waterfall(shap_values[0], show=False)

plt.tight_layout()
plt.savefig("single_prediction_explanation.png", dpi=300)
plt.show()

print("\nExplanation saved as single_prediction_explanation.png")
print("========================================")
print("Completed Successfully!")
print("========================================")