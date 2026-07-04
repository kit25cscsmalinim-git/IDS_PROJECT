import joblib
import pandas as pd

# Load saved model
model = joblib.load("ids_model.pkl")

# Load test dataset
data = pd.read_csv("dataset/KDDTest+.txt", header=None)

# Features only
X = data.iloc[:, :-1]

# Convert text columns to numbers
for col in X.select_dtypes(include=['object', 'string']).columns:
    X[col] = X[col].astype('category').cat.codes

# Predict first 10 samples
predictions = model.predict(X.head(10))

print("Predictions:")
print(predictions)