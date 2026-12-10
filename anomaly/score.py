import os
import joblib, numpy as np, pandas as pd
try:
    from .features import from_events, build_features
except ImportError:
    from features import from_events, build_features

try:
    _B = joblib.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.joblib"))
except Exception:
    _B = None


def _mark(events, score, status):
    return [{**e, "anomaly_score": score, "anomaly_status": status} for e in events]


def enrich_events(events, window="10s"):
    """Adds anomaly_score (float 0..1 or None) and anomaly_status
    (ok | model_unavailable | invalid_input) at the root of each event.
    Score is per (src_ip, 10 s window). Never raises."""
    events = list(events)
    if _B is None:
        return _mark(events, None, "model_unavailable")
    try:
        f = build_features(from_events(events), window)
        if len(f) == 0:
            return _mark(events, None, "invalid_input")
        raw = -_B["pipe"].score_samples(f[_B["feats"]])
        f["score"] = np.clip((raw - 0.3) / 0.5, 0, 1)
        lut = {(r.src_ip, r.win): float(r.score) for r in f.itertuples()}
    except Exception:
        return _mark(events, None, "invalid_input")
    out = []
    for e in events:
        try:
            s = lut.get((e["src_ip"], pd.to_datetime(e["timestamp"], utc=True).floor(window)))
        except Exception:
            s = None
        out.append({**e, "anomaly_score": s,
                    "anomaly_status": "ok" if s is not None else "invalid_input"})
    return out
