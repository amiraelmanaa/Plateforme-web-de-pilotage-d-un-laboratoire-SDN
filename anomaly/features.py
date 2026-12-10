import json, numpy as np, pandas as pd
FEATS = ["n_conn","n_dest_ports","n_dest_ips","sum_orig_bytes","sum_resp_bytes",
         "mean_duration","frac_failed","n_alerts","max_sev","n_http"]
FAILED = {"S0","REJ","RSTOS0","RSTRH","SH","SHR","OTH"}
COLS = ["source","event_type","timestamp","src_ip","dest_ip","dest_port",
        "severity","conn_state","orig_bytes","resp_bytes","duration"]

def _rows(events):
    for e in events:
        ip = e.get("src_ip")
        if not ip or "." not in ip:      # IPv4 only
            continue
        d = e.get("details") or {}
        yield (e.get("source"), e.get("event_type"), e.get("timestamp"), ip,
               e.get("dest_ip"), e.get("dest_port"), e.get("severity"),
               d.get("conn_state"), d.get("orig_bytes"), d.get("resp_bytes"), d.get("duration"))

def from_events(events):
    df = pd.DataFrame(list(_rows(events)), columns=COLS)
    df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    return df.dropna(subset=["ts"])

def load(path):
    def gen():
        with open(path) as f:
            for l in f:
                try: yield json.loads(l)
                except Exception: continue
    return from_events(gen())

def build_features(df, window="10s"):
    df = df.copy(); df["win"] = df["ts"].dt.floor(window)
    conn = df[(df.source == "zeek") & (df.event_type == "conn")].copy()
    conn["failed"] = conn["conn_state"].isin(FAILED)
    for c in ["orig_bytes","resp_bytes","duration"]:
        conn[c] = pd.to_numeric(conn[c], errors="coerce").fillna(0)
    g = conn.groupby(["src_ip","win"])
    f = pd.DataFrame({"n_conn": g.size(), "n_dest_ports": g["dest_port"].nunique(),
        "n_dest_ips": g["dest_ip"].nunique(), "sum_orig_bytes": g["orig_bytes"].sum(),
        "sum_resp_bytes": g["resp_bytes"].sum(), "mean_duration": g["duration"].mean(),
        "frac_failed": g["failed"].mean()})
    a = df[df.event_type == "alert"].groupby(["src_ip","win"]).agg(
        n_alerts=("event_type","size"), max_sev=("severity","max"))
    h = df[(df.source == "zeek") & (df.event_type == "http")].groupby(["src_ip","win"]).size().rename("n_http")
    out = f.join(a, how="left").join(h, how="left").fillna(0).reset_index()
    for c in ["n_conn","n_dest_ports","n_dest_ips","sum_orig_bytes","sum_resp_bytes","n_alerts","n_http"]:
        out[c] = np.log1p(out[c])
    return out

def trim_edges(f):
    """Drop the first and last window of each src_ip (partial windows at capture start/end)."""
    g = f.groupby("src_ip")["win"]
    return f[(f["win"] != g.transform("min")) & (f["win"] != g.transform("max"))]
