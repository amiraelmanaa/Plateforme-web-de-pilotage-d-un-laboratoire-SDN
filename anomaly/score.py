import os, joblib, numpy as np, pandas as pd
from features import from_events, build_features

try:
    _B = joblib.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.joblib"))
except Exception:
    _B = None

def enrich_events(events, window="10s"):
    """Adds anomaly_score (0..1 or None) and anomaly_status (ok|model_unavailable|invalid_input).
    The score is per (src_ip, 10 s window)."""
    if _B is None:
        return [{**e, "anomaly_score": None, "anomaly_status": "model_unavailable"} for e in events]
    f = build_features(from_events(events), window)
    raw = -_B["pipe"].score_samples(f[_B["feats"]])
    f["score"] = np.clip((raw - 0.3) / 0.5, 0, 1)
    lut = {(r.src_ip, r.win): float(r.score) for r in f.itertuples()}
    out = []
    for e in events:
        try:
            s = lut.get((e["src_ip"], pd.to_datetime(e["timestamp"], utc=True).floor(window)))
        except Exception:
            s = None
        out.append({**e, "anomaly_score": s,
                    "anomaly_status": "ok" if s is not None else "invalid_input"})
    return out
