import pandas as pd
import joblib
from datetime import datetime

# ----------------------------------------
# Load Trained Model and Encoders
# ----------------------------------------

model = joblib.load("models/ids_model.pkl")

feature_encoders = joblib.load("models/feature_encoders.pkl")

label_encoder = joblib.load("models/label_encoder.pkl")

feature_names = joblib.load("models/feature_names.pkl")

feature_importance = model.feature_importances_

# ----------------------------------------
# Predict Function
# ----------------------------------------

def predict_dataset(file_path):

    # Load Dataset
    print("Predictor Started")

    data = pd.read_csv(file_path, header=None)

    print("Dataset Shape :", data.shape)

    X = data.iloc[:, :-2].copy()

    print("Feature Shape :", X.shape)

    print("Model expects :", model.n_features_in_)

    # Encode categorical columns
    for col, encoder in feature_encoders.items():

        X[col] = X[col].astype(str)

        known = set(encoder.classes_)

        X[col] = X[col].apply(
            lambda x: x if x in known else encoder.classes_[0]
        )

        X[col] = encoder.transform(X[col])

    # ----------------------------------------
    # Prediction
    # ----------------------------------------

    print("Encoding Finished")

    print("Starting Prediction")

    prediction = model.predict(X)

    print("Prediction Finished")

    probability = model.predict_proba(X)

    labels = label_encoder.inverse_transform(prediction)
    print("Unique labels:", set(labels))
    # ----------------------------------------
    # AI Confidence
    # ----------------------------------------

    confidence = round(
        probability.max(axis=1).mean() * 100,
        2
    )

    # ----------------------------------------
    # Top 5 Important Features
    # ----------------------------------------

    top_indices = sorted(
        range(len(feature_importance)),
        key=lambda i: feature_importance[i],
        reverse=True
    )[:5]

    top_features = [
        feature_names[i]
        for i in top_indices
    ]

    # ----------------------------------------
    # Count Attack Categories
    # ----------------------------------------

    normal = (labels == "Normal").sum()

    dos = (labels == "DoS").sum()

    probe = (labels == "Probe").sum()

    r2l = (labels == "R2L").sum()

    u2r = (labels == "U2R").sum()

    attack = dos + probe + r2l + u2r

    total = len(labels)

    attack_percentage = round(
        attack / total * 100,
        2
    )

    # ----------------------------------------
    # Most Common Attack
    # ----------------------------------------

    attack_types = {
        "DoS": dos,
        "Probe": probe,
        "R2L": r2l,
        "U2R": u2r
    }

    top_attack = max(
        attack_types,
        key=attack_types.get
    )

    # ----------------------------------------
    # Risk Level
    # ----------------------------------------

    if attack_percentage < 10:
        risk = "LOW"

    elif attack_percentage < 30:
        risk = "MEDIUM"

    else:
        risk = "HIGH"

    # ----------------------------------------
    # AI Recommendation
    # ----------------------------------------

    recommendations = {

        "DoS":
        "Investigate bandwidth spikes and block suspicious IP addresses.",

        "Probe":
        "Monitor scanning activity and review firewall rules.",

        "R2L":
        "Inspect authentication logs and verify user accounts.",

        "U2R":
        "Investigate privilege escalation attempts immediately.",

        "Normal":
        "Traffic appears normal."
    }

    if attack == 0:
        recommendation = recommendations["Normal"]
        top_attack = "None"

    else:
        recommendation = recommendations.get(
            top_attack,
            "Monitor the network carefully."
        )

    # ----------------------------------------
    # Return Results
    # ----------------------------------------

    return {

        "total": int(total),

        "normal": int(normal),

        "attack": int(attack),

        "dos": int(dos),

        "probe": int(probe),

        "r2l": int(r2l),

        "u2r": int(u2r),

        "top_attack": top_attack,

        "attack_percentage": attack_percentage,

        "risk": risk,

        "confidence": confidence,

        "recommendation": recommendation,

        "top_features": top_features,

        "date": datetime.now().strftime(
            "%d-%m-%Y %H:%M"
        )

    }