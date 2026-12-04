"""Low-dependency streaming benchmark for Hybrid v4 edge runtime."""
import argparse, csv, json, time
from pathlib import Path
from hybrid_v4_edge_runtime import HybridV4EdgeRuntime

def parse(row):
    timestamp=float(row[0]); can_id=int(row[1],16); dlc=int(row[2])
    payload=[int(v,16) for v in row[3:3+dlc]]
    return timestamp,can_id,payload

def main(model, capture, limit):
    runtime=HybridV4EdgeRuntime(model)
    frames=alerts=decisions=0
    started=time.perf_counter()
    with capture.open(newline="") as f:
        for row in csv.reader(f):
            if frames>=limit:
                break
            timestamp,can_id,payload=parse(row)
            result=runtime.push(timestamp,can_id,payload)
            decisions += len(result)
            alerts += sum(int(d["alert"]) for d in result)
            frames += 1
    result=runtime.flush()
    decisions += len(result)
    alerts += sum(int(d["alert"]) for d in result)
    elapsed=time.perf_counter()-started
    report={
        "frames":frames,
        "decisions":decisions,
        "alerts":alerts,
        "seconds":elapsed,
        "frames_per_second":frames/elapsed,
        "scope":"CSV parsing + pure NumPy/Python 100 ms accumulation + hybrid decision; no pandas/sklearn/torch/onnx.",
    }
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--model",type=Path,required=True)
    p.add_argument("--capture",type=Path,required=True)
    p.add_argument("--limit",type=int,default=100000)
    a=p.parse_args(); main(a.model,a.capture,a.limit)
