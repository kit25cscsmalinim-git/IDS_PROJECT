from predictor import predict_dataset

result = predict_dataset("dataset/KDDTest+.txt")

print("\nPrediction Result")
print("-" * 30)

for key, value in result.items():
    print(f"{key}: {value}")