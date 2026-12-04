"""Export the frozen model and measure CPU/ONNX parity without model selection."""
import argparse
import json
import platform
import time
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch

from edge_v2 import CompactMLP, FEATURES


def export(directory):
    metadata = json.loads((directory / 'metadata.json').read_text())
    model = CompactMLP(hidden=metadata['selected']['hidden']).eval()
    model.load_state_dict(torch.load(directory / 'weights.pt', map_location='cpu', weights_only=True))
    path = directory / 'model.onnx'
    torch.onnx.export(model, torch.zeros(1, len(FEATURES)), str(path),
                      input_names=['features'], output_names=['logit'], opset_version=17,
                      dynamic_axes={'features': {0: 'batch'}, 'logit': {0: 'batch'}}, dynamo=False)
    onnx.checker.check_model(onnx.load(str(path)))
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(str(path), sess_options=options, providers=['CPUExecutionProvider'])
    rng = np.random.default_rng(17)
    max_error = 0.
    benchmarks = {}
    for batch in (1, 32, 1024):
        x = rng.normal(size=(batch, len(FEATURES))).astype(np.float32)
        with torch.inference_mode():
            reference = model(torch.from_numpy(x)).numpy()
        actual = session.run(None, {'features': x})[0]
        np.testing.assert_allclose(actual, reference, rtol=1e-4, atol=1e-4)
        max_error = max(max_error, float(np.max(np.abs(actual - reference))))
        for _ in range(50):
            session.run(None, {'features': x})
        times = []
        for _ in range(1000):
            start = time.perf_counter_ns()
            session.run(None, {'features': x})
            times.append((time.perf_counter_ns() - start) / 1e6)
        benchmarks[str(batch)] = {'median_ms': float(np.median(times)),
                                 'p95_ms': float(np.quantile(times, .95))}
    result = {'onnx_bytes': path.stat().st_size, 'max_absolute_logit_error': max_error,
              'cpu': platform.processor(), 'platform': platform.platform(),
              'onnxruntime': ort.__version__, 'threads': 1,
              'batch_latency': benchmarks,
              'scope': 'Model inference only; excludes window accumulation and feature extraction.'}
    (directory / 'export_report.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    export(parser.parse_args().directory)
