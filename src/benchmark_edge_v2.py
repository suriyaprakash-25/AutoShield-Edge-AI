"""Local raw replay, online/offline feature parity and end-to-end CPU timing."""
import argparse
import csv
import json
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort
import pandas as pd

from edge_v2 import (PAYLOAD, EdgePredictor, WindowAccumulator, aggregate_windows,
                     feature_matrix, parse_row)


def benchmark(model_dir, capture, limit):
    rows = []
    with capture.open() as f:
        for i, row in enumerate(csv.reader(f)):
            if i >= limit:
                break
            rows.append(parse_row(row))
    frame = pd.DataFrame(rows, columns=['time', 'id', 'dlc', *PAYLOAD, 'label'])
    frame['session'], frame['split'] = 0, 'test'
    reference = aggregate_windows(frame).sort_values(['window', 'id'])
    predictor = EdgePredictor(model_dir)
    accumulator, online = WindowAccumulator(), []
    started = time.perf_counter()
    for row in frame.itertuples():
        completed = accumulator.push(row.time, row.id, [getattr(row, b) for b in PAYLOAD][:row.dlc])
        if completed is not None:
            predictor.score(completed)
            online.append(completed)
    completed = accumulator.finish()
    predictor.score(completed)
    online.append(completed)
    elapsed = time.perf_counter() - started
    online = pd.concat(online).sort_values(['window', 'id'])
    x = feature_matrix(online, predictor.profile)
    np.testing.assert_allclose(x, feature_matrix(reference, predictor.profile), rtol=1e-5, atol=1e-5)
    native = predictor.score(online)
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    session = ort.InferenceSession(str(model_dir / 'model.onnx'), sess_options=options,
                                   providers=['CPUExecutionProvider'])
    exported = session.run(None, {'features': ((x - predictor.mean) / predictor.scale).astype(np.float32)})[0]
    np.testing.assert_allclose(native, exported, rtol=1e-4, atol=1e-4)
    assert np.array_equal(native > predictor.metadata['threshold'], exported > predictor.metadata['threshold'])
    result = {'frames': len(frame), 'windows': len(online), 'replay_seconds': elapsed,
              'frames_per_second': len(frame) / elapsed,
              'capture_duration_seconds': float(frame.time.max() - frame.time.min()),
              'online_offline_feature_parity': True, 'onnx_decision_parity': True,
              'max_onnx_logit_error': float(np.max(np.abs(native - exported))),
              'scope': 'In-memory sequential replay including online features and TorchScript inference; excludes file parsing and hardware I/O.'}
    (model_dir / 'replay_benchmark.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--limit', type=int, default=50000)
    args = parser.parse_args()
    benchmark(args.model, args.capture, args.limit)
