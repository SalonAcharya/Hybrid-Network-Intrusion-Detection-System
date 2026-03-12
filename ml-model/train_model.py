import json
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
import joblib

DATA = "cicids2017_clean.csv"

# 1) Load
df = pd.read_csv(DATA)

# 2) Define features exactly as our "frozen" schema
feature_cols = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]
label_col = "Label"

# 3) X/y
X = df[feature_cols].copy()
y = df[label_col].map(lambda v: 0 if str(v).strip().upper() == "BENIGN" else 1)

# 4) Split (stratified)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# 5) Scale (store scaler for live use)
scaler = StandardScaler()
X_train_s = scaler.fit_transform(X_train)
X_test_s = scaler.transform(X_test)

# 6) Baseline model (fast + strong for 8 features)
model = LogisticRegression(
    max_iter=2000,
    n_jobs=-1,
    class_weight="balanced",  # helps when class ratio is uneven
    solver="lbfgs"
)
model.fit(X_train_s, y_train)

# 7) Evaluate
y_pred = model.predict(X_test_s)
print("\nConfusion matrix (rows=true, cols=pred):")
print(confusion_matrix(y_test, y_pred))

print("\nClassification report:")
print(classification_report(y_test, y_pred, target_names=["BENIGN", "ATTACK"]))

# 8) Save artifacts (these are required for the live pipeline)
joblib.dump(model, "model_logreg.joblib")
joblib.dump(scaler, "scaler.joblib")
with open("feature_list.json", "w") as f:
    json.dump(feature_cols, f, indent=2)

print("\nSaved:")
print("- model_logreg.joblib")
print("- scaler.joblib")
print("- feature_list.json")
