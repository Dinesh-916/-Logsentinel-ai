import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate per-IP behavior and isolate statistical outliers with Isolation Forest."""
    if df.empty:
        return pd.DataFrame()

    agg = df.groupby("ip").agg(
        total_events=("event", "count"),
        failed_ssh=("event", lambda s: (s == "ssh_failed_login").sum()),
        http_4xx=("status", lambda s: (s >= 400).sum()),
        unique_endpoints=("endpoint", "nunique"),
        sample_log=("raw", "first"),
    ).reset_index()

    agg["error_ratio"] = ((agg["failed_ssh"] + agg["http_4xx"]) / agg["total_events"].clip(lower=1)).round(2)

    features = agg[["total_events", "failed_ssh", "http_4xx", "unique_endpoints", "error_ratio"]]
    model = IsolationForest(contamination=0.25, random_state=42)
    preds = model.fit_predict(features)
    scores = model.decision_function(features)

    agg["anomaly_score"] = (-scores).round(3)
    agg["is_anomalous"] = (preds == -1) | (agg["failed_ssh"] >= 8) | (agg["http_4xx"] >= 8)
    return agg.sort_values(by=["is_anomalous", "anomaly_score", "total_events"], ascending=False)
