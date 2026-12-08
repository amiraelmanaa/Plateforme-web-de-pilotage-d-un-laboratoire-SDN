import json, joblib, numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score, roc_curve, precision_recall_fscore_support
from features import load, build_features, trim_edges, FEATS

def to_score(raw): return np.clip((raw - 0.3) / 0.5, 0, 1)   # 0..1, higher = more abnormal

# --- labels (epoch seconds) ---
lab = dict(l.split() for l in open("data/labels.txt"))
iv = {"scan": (int(lab["scan_start"]), int(lab["scan_end"])),
      "flood": (int(lab["flood_start"]), int(lab["flood_end"]))}

# --- features ---
fn = trim_edges(build_features(load("data/normal.jsonl")))
fa = build_features(load("data/attack.jsonl"))
fa = pd.concat([trim_edges(fa[fa.src_ip != "10.0.1.15"]), fa[fa.src_ip == "10.0.1.15"]], ignore_index=True)
for f in (fn, fa): f["t0"] = f["win"].astype("int64") // 10**9 if f["win"].dtype.kind == "M" else 0
fn["t0"] = fn["win"].map(lambda w: int(w.timestamp()))
fa["t0"] = fa["win"].map(lambda w: int(w.timestamp()))

# --- split normal traffic by time: 70% tuning/train, 30% test ---
cut = fn["t0"].quantile(0.7)
train, ntest = fn[fn.t0 <= cut], fn[fn.t0 > cut]
print(f"train windows: {len(train)} | normal test windows: {len(ntest)}")

pipe = make_pipeline(StandardScaler(), IsolationForest(n_estimators=200, random_state=42))
pipe.fit(train[FEATS])
thr = float(np.percentile(to_score(-pipe.score_samples(train[FEATS])), 95))   # from NORMAL data only
joblib.dump({"pipe": pipe, "thr": thr, "feats": FEATS}, "model.joblib")

# --- test set: held-out normal + attack capture ---
fa["label"] = 0; fa["kind"] = "normal"
for k, (s, e) in iv.items():
    m = (fa.src_ip == "10.0.1.15") & (fa.t0 + 10 > s) & (fa.t0 < e)
    fa.loc[m, "label"] = 1; fa.loc[m, "kind"] = k
fa = fa[(fa.label == 1) | (fa.src_ip != "10.0.1.15")]
ntest = ntest.assign(label=0, kind="normal")
test = pd.concat([ntest, fa], ignore_index=True)
test["score"] = to_score(-pipe.score_samples(test[FEATS]))
test["pred"] = (test.score > thr).astype(int)
test.to_csv("results/test_scores.csv", index=False)

auc = roc_auc_score(test.label, test.score)
p, r, f1, _ = precision_recall_fscore_support(test.label, test.pred, average="binary", zero_division=0)
fpr = float(test[test.label == 0].pred.mean())
res = {"train_windows": len(train), "test_normal": int((test.label == 0).sum()),
       "test_attack": int((test.label == 1).sum()), "threshold": thr, "roc_auc": auc,
       "precision": p, "recall": r, "f1": f1, "false_positive_rate": fpr}
for k in iv:
    s = test[test.kind == k]
    res[f"detected_{k}"] = f"{int(s.pred.sum())}/{len(s)}"
json.dump(res, open("results/metrics.json", "w"), indent=2)
print(json.dumps(res, indent=2))

plt.figure(figsize=(7,4))
bins = np.linspace(0, 1, 30)
plt.hist(test[test.label == 0].score, bins, alpha=.7, label="normal")
plt.hist(test[test.label == 1].score, bins, alpha=.7, label="attack")
plt.axvline(thr, color="k", ls="--", label="threshold")
plt.xlabel("anomaly score"); plt.ylabel("windows"); plt.legend(); plt.tight_layout()
plt.savefig("results/hist_scores.png", dpi=150)
fp, tp, _ = roc_curve(test.label, test.score)
plt.figure(figsize=(4.5,4)); plt.plot(fp, tp); plt.plot([0,1],[0,1],"--")
plt.xlabel("false positive rate"); plt.ylabel("true positive rate"); plt.title(f"ROC (AUC={auc:.3f})")
plt.tight_layout(); plt.savefig("results/roc.png", dpi=150)
