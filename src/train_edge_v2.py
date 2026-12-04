"""Reproducible supervised experiment with a sealed chronological holdout."""
from __future__ import annotations

import argparse
import copy
import json
import platform
import re
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, confusion_matrix
from sklearn.preprocessing import StandardScaler

from edge_v2 import (FEATURES, PAYLOAD, WINDOW, CompactMLP, EdgePredictor,
                     aggregate_windows, feature_matrix, file_hash, fit_profile,
                     partition_frames, read_capture, remove_cross_capture_duplicates)


def save_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, allow_nan=False))


def measure(y, scores, threshold):
    tn, fp, fn, tp = confusion_matrix(y, scores > threshold, labels=[0, 1]).ravel()
    return {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp),
            'recall': float(tp / max(1, tp + fn)),
            'precision': float(tp / max(1, tp + fp)),
            'f1': float(2 * tp / max(1, 2 * tp + fp + fn)),
            'false_positive_rate': float(fp / max(1, fp + tn)),
            'average_precision': float(average_precision_score(y, scores)) if np.any(y) else None,
            'windows': int(len(y))}


def choose_threshold(y, scores, false_positive_budget=.001):
    normal = np.asarray(scores)[np.asarray(y) == 0]
    if not len(normal):
        raise ValueError('Threshold calibration requires benign windows')
    return float(np.quantile(normal, 1 - false_positive_budget, method='higher'))


def grouped_metrics(table, scores, threshold):
    result = {'overall': measure(table.label.to_numpy(), scores, threshold)}
    for source in table.source.unique():
        mask = (table.source == source).to_numpy()
        result[source] = measure(table.label.to_numpy()[mask], scores[mask], threshold)
    return result


def prepare(raw, output):
    captures, manifest = {}, {}
    names = {'dos': 'DoS_dataset.csv', 'fuzzy': 'Fuzzy_dataset.csv',
             'gear': 'gear_dataset.csv', 'rpm': 'RPM_dataset.csv'}
    for name, filename in names.items():
        path = raw / filename
        print('READ', name, flush=True)
        captures[name] = read_capture(path)
        manifest[name] = {'sha256': file_hash(path), 'frames': len(captures[name]),
                          'injected': int(captures[name].label.sum())}
    print('CHECK_CROSS_CAPTURE_DUPLICATES', flush=True)
    captures, removed = remove_cross_capture_duplicates(captures)
    tables = []
    for name, frame in captures.items():
        frame = partition_frames(frame)
        manifest[name]['cross_capture_duplicates_excluded'] = removed[name]
        manifest[name]['purged_frames'] = int((frame.split == 'purged').sum())
        manifest[name]['sessions'] = int(frame.session.nunique())
        table = aggregate_windows(frame[frame.split != 'purged'])
        table['source'] = name
        tables.append(table)
        print('FEATURES', name, len(table), flush=True)
    table = pd.concat(tables, ignore_index=True)
    table.to_pickle(output / 'features.pkl')
    save_json(output / 'data_manifest.json', manifest)
    prepare_external(raw, output)


def prepare_external(raw, output):
    manifest = json.loads((output / 'data_manifest.json').read_text())
    # Independent normal capture is external-only. Its IDs/distribution may differ.
    normal_path = raw / 'normal_run_data' / 'normal_run_data.txt'
    if normal_path.exists():
        print('READ_EXTERNAL_NORMAL', flush=True)
        rows, quarantined = [], []
        pattern = re.compile(r'Timestamp:\s*(\S+)\s+ID:\s*(\S+).*DLC:\s*(\d+)\s*(.*)')
        with normal_path.open() as stream:
            for line_number, line in enumerate(stream, 1):
                match = pattern.search(line)
                if match is None:
                    if not line.endswith('\n') and line.startswith('Timestamp:'):
                        quarantined.append({'line': line_number, 'reason': 'truncated final record'})
                        continue
                    raise ValueError(f'Invalid normal line {line_number}')
                stamp, identifier, dlc, payload = match.groups()
                from edge_v2 import parse_row
                rows.append(parse_row([stamp, identifier, dlc, *payload.split(), 'R']))
        normal = pd.DataFrame(rows, columns=['time', 'id', 'dlc', *PAYLOAD, 'label'])
        delta = normal.time.diff()
        normal['session'] = ((delta > 5) | (delta < 0)).cumsum()
        normal['split'] = 'external'
        features = aggregate_windows(normal)
        features['source'] = 'external_normal'
        features.to_pickle(output / 'external_normal.pkl')
        manifest['external_normal'] = {'sha256': file_hash(normal_path), 'frames': len(normal),
                                       'windows': len(features), 'quarantined': quarantined}
        save_json(output / 'data_manifest.json', manifest)


def infer(model, x, device):
    model.eval()
    with torch.inference_mode():
        return np.concatenate([model(torch.as_tensor(batch, device=device)).float().cpu().numpy()
                               for batch in np.array_split(x, max(1, int(np.ceil(len(x) / 32768))))])


def train(output, epochs):
    torch.set_num_threads(4)
    torch.manual_seed(17)
    np.random.seed(17)
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    if device == 'cuda':
        torch.backends.cuda.matmul.allow_tf32 = True
    table = pd.read_pickle(output / 'features.pkl')
    parts = {s: table[table.split == s].reset_index(drop=True)
             for s in ('train', 'validation', 'calibration', 'test')}
    if any(len(t) == 0 for t in parts.values()):
        raise ValueError('Empty partition')
    profile = fit_profile(parts['train'])
    scaler = StandardScaler().fit(feature_matrix(parts['train'], profile))
    # No test or calibration tensors are constructed during model selection.
    xtrain = scaler.transform(feature_matrix(parts['train'], profile)).astype(np.float32)
    xval = scaler.transform(feature_matrix(parts['validation'], profile)).astype(np.float32)
    ytrain = parts['train'].label.to_numpy(dtype=np.float32)
    yval = parts['validation'].label.to_numpy()
    xt = torch.as_tensor(xtrain, device=device)
    yt = torch.as_tensor(ytrain, device=device)
    candidates, best = [], None
    for hidden in (32, 64, 128):
        for seed in (17, 29):
            torch.manual_seed(seed)
            model = CompactMLP(hidden=hidden).to(device)
            optimizer = torch.optim.AdamW(model.parameters(), lr=.002, weight_decay=.0001)
            scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, epochs)
            pos_weight = torch.tensor(float(np.clip((ytrain == 0).sum() / max(1, ytrain.sum()), 1, 20)), device=device)
            loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=pos_weight)
            best_loss, stale, state = float('inf'), 0, None
            started = time.perf_counter()
            for epoch in range(epochs):
                model.train()
                order = torch.randperm(len(xt), device=device)
                for index in order.split(8192):
                    optimizer.zero_grad(set_to_none=True)
                    loss = loss_fn(model(xt[index]), yt[index])
                    loss.backward()
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 5)
                    optimizer.step()
                scheduler.step()
                scores = infer(model, xval, device)
                val_loss = float(np.mean(np.logaddexp(0, scores) - yval * scores))
                if val_loss < best_loss - 1e-6:
                    best_loss, stale, state = val_loss, 0, copy.deepcopy(model.state_dict())
                else:
                    stale += 1
                if stale >= 8:
                    break
            model.load_state_dict(state)
            scores = infer(model, xval, device)
            threshold = choose_threshold(yval, scores)
            metrics = grouped_metrics(parts['validation'], scores, threshold)
            recalls = [metrics[s]['recall'] for s in ('dos', 'fuzzy', 'gear', 'rpm')]
            candidate = {'hidden': hidden, 'seed': seed, 'epochs': epoch + 1,
                         'parameters': sum(p.numel() for p in model.parameters()),
                         'seconds': time.perf_counter() - started, 'validation': metrics}
            candidates.append(candidate)
            # Prespecified worst-scenario recall then overall F1, size tie-break.
            rank = (min(recalls), metrics['overall']['f1'], -candidate['parameters'])
            if best is None or rank > best[0]:
                best = (rank, candidate, copy.deepcopy(model).cpu())
            print('CANDIDATE', json.dumps(candidate), flush=True)
            save_json(output / 'selection_progress.json', candidates)
    _, selected, model = best
    calibration = parts['calibration']
    xcal = scaler.transform(feature_matrix(calibration, profile)).astype(np.float32)
    threshold = choose_threshold(calibration.label.to_numpy(), infer(model, xcal, 'cpu'))
    metadata = {'schema_version': 2, 'task': 'supervised_known_attack_detection',
                'window_seconds': WINDOW, 'features': FEATURES, 'profile': profile,
                'mean': scaler.mean_.tolist(), 'scale': scaler.scale_.tolist(),
                'threshold': threshold, 'threshold_space': 'logit',
                'calibration_false_positive_budget': .001, 'selected': selected,
                'torch': torch.__version__, 'device': torch.cuda.get_device_name(0) if device == 'cuda' else 'cpu',
                'python': platform.python_version(), 'numpy': np.__version__,
                'source_sha256': {p.name: file_hash(p) for p in (Path(__file__), Path(__file__).with_name('edge_v2.py'))}}
    model_dir = output / 'model'
    model_dir.mkdir(exist_ok=True)
    save_json(model_dir / 'metadata.json', metadata)
    torch.save(model.state_dict(), model_dir / 'weights.pt')
    traced = torch.jit.trace(model.eval(), torch.zeros(1, len(FEATURES)))
    traced.save(str(model_dir / 'model.ts'))
    save_json(output / 'selection_frozen.json', {'selected': selected, 'threshold': threshold,
                                              'candidates': candidates})
    print('SELECTION_FROZEN_OPENING_TEST', flush=True)
    # One selected neural model is evaluated after selection and calibration freeze.
    test = parts['test']
    predictor = EdgePredictor(model_dir)
    scores = predictor.score(test)
    xtest = scaler.transform(feature_matrix(test, profile)).astype(np.float32)
    np.testing.assert_allclose(scores, infer(model, xtest, 'cpu'), atol=2e-5, rtol=2e-5)
    report = {'selected': selected, 'test': grouped_metrics(test, scores, threshold),
              'partition_counts': {s: {'windows': len(t), 'positive': int(t.label.sum())} for s, t in parts.items()},
              'artifact_reload_parity': True, 'threshold': threshold,
              'limitations': ['Chronological within-capture testing, not independent vehicles.',
                              'Supervised known attacks; no zero-day claim.',
                              '100 ms window accumulation delay precedes inference.',
                              'No physical ECU attribution or safe mitigation validation.']}
    # Fixed comparator: not used to reselect the neural model after test access.
    baseline = HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15, random_state=17)
    baseline.fit(xtrain, ytrain)
    base_threshold = choose_threshold(calibration.label.to_numpy(), baseline.predict_proba(xcal)[:, 1])
    report['histogram_tree_comparator'] = grouped_metrics(test, baseline.predict_proba(xtest)[:, 1], base_threshold)
    external_path = output / 'external_normal.pkl'
    if external_path.exists():
        external = pd.read_pickle(external_path)
        report['external_normal'] = measure(external.label.to_numpy(), predictor.score(external), threshold)
        report['external_normal']['unknown_id_fraction'] = float((~external.id.isin(profile)).mean())
    for batch in (1, 32):
        sample = torch.from_numpy(xtest[:batch])
        for _ in range(100):
            traced(sample)
        durations = []
        with torch.inference_mode():
            for _ in range(1000):
                t = time.perf_counter_ns()
                traced(sample)
                durations.append((time.perf_counter_ns() - t) / 1e6)
        report[f'server_cpu_batch_{batch}_ms'] = {'median': float(np.median(durations)),
                                               'p95': float(np.quantile(durations, .95))}
    report['torchscript_bytes'] = (model_dir / 'model.ts').stat().st_size
    np.savez_compressed(output / 'test_predictions.npz', scores=scores, labels=test.label.to_numpy(),
                        source=test.source.to_numpy(dtype=str), window=test.window.to_numpy(),
                        can_id=test.id.to_numpy())
    save_json(output / 'report.json', report)
    print('COMPLETE', json.dumps(report), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--stage', choices=['prepare', 'external', 'train', 'all'], default='all')
    parser.add_argument('--epochs', type=int, default=50)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if args.stage in ('prepare', 'all'):
        prepare(args.raw, args.output)
    if args.stage == 'external':
        prepare_external(args.raw, args.output)
    if args.stage in ('train', 'all'):
        train(args.output, args.epochs)
