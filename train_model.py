import os
import pandas as pd
import joblib
import matplotlib.pyplot as plt

from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

print("=" * 60)
print("AI Intrusion Detection System")
print("=" * 60)

# -----------------------------
# Create models folder
# -----------------------------

os.makedirs("models", exist_ok=True)

# -----------------------------
# Load Dataset
# -----------------------------

print("\nLoading Dataset...")

data = pd.read_csv("dataset/KDDTrain+.txt", header=None)

print("Dataset Loaded Successfully!")
print("Shape :", data.shape)

# -----------------------------
# Features and Labels
# -----------------------------

X = data.iloc[:, :-2].copy()

y = data.iloc[:, -2].copy()

# -----------------------------
# Convert to Binary
# -----------------------------

dos = [
    "back","land","neptune","pod","smurf",
    "teardrop","mailbomb","apache2",
    "processtable","udpstorm"
]

probe = [
    "ipsweep","nmap","portsweep","satan","mscan","saint"
]

r2l = [
    "ftp_write","guess_passwd","imap","multihop",
    "phf","spy","warezclient","warezmaster",
    "snmpgetattack","snmpguess",
    "xlock","xsnoop","sendmail","named"
]

u2r = [
    "buffer_overflow","loadmodule","perl","rootkit",
    "httptunnel","ps","sqlattack","xterm"
]

def attack_category(label):
    if label == "normal":
        return "Normal"
    elif label in dos:
        return "DoS"
    elif label in probe:
        return "Probe"
    elif label in r2l:
        return "R2L"
    elif label in u2r:
        return "U2R"
    return "Attack"

y = y.apply(attack_category)

print("\nClass Distribution")
print(y.value_counts())

# -----------------------------
# Encode Categorical Features
# -----------------------------

print("\nEncoding categorical columns...")

encoders = {}

for col in X.select_dtypes(include=["object", "string"]).columns:

    encoder = LabelEncoder()

    X[col] = encoder.fit_transform(X[col].astype(str))

    encoders[col] = encoder

# Save encoders
joblib.dump(encoders, "models/feature_encoders.pkl")

# -----------------------------
# Encode Labels
# -----------------------------

target_encoder = LabelEncoder()

y = target_encoder.fit_transform(y)

joblib.dump(target_encoder, "models/label_encoder.pkl")

# -----------------------------
# Train Test Split
# -----------------------------

X_train, X_test, y_train, y_test = train_test_split(

    X,

    y,

    test_size=0.2,

    random_state=42,

    stratify=y

)

print("\nTraining Features :", X_train.shape[1])

# -----------------------------
# Train Model
# -----------------------------

print("\nTraining Random Forest...")

model = RandomForestClassifier(

    n_estimators=200,

    random_state=42,

    n_jobs=-1

)

model.fit(X_train, y_train)

print("Model expects", model.n_features_in_, "features")

# -----------------------------
# Prediction
# -----------------------------

prediction = model.predict(X_test)

accuracy = accuracy_score(y_test, prediction)

print("\nAccuracy :", round(accuracy * 100, 2), "%")

print("\nClassification Report\n")

print(

    classification_report(

        y_test,

        prediction,

        target_names=target_encoder.classes_

    )

)

# -----------------------------
# Save Model FIRST
# -----------------------------

print("\nSaving model...")

joblib.dump(model, "models/ids_model.pkl")
joblib.dump(list(X.columns), "models/feature_names.pkl")

print("✔ feature_names.pkl saved")

print("✔ ids_model.pkl saved")

print("✔ label_encoder.pkl saved")

print("✔ feature_encoders.pkl saved")

# -----------------------------
# Confusion Matrix
# -----------------------------

cm = confusion_matrix(y_test, prediction)

plt.figure(figsize=(6,5))

plt.imshow(cm)

plt.title("Confusion Matrix")

plt.xlabel("Predicted")

plt.ylabel("Actual")

for i in range(len(cm)):
    for j in range(len(cm)):
        plt.text(j, i, cm[i][j],
                 ha="center",
                 va="center",
                 color="white")

plt.tight_layout()

plt.savefig("confusion_matrix.png", dpi=300)

plt.close()

print("✔ confusion_matrix.png saved")

print("\nTraining Completed Successfully!")

print("="*60)