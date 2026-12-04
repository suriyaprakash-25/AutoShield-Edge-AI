"""Compact supervised CAN detector experiment. Labels never enter features.

Unit of prediction: one CAN ID in one completed 100 ms tumbling window.
This is a known-attack benchmark, not evidence of zero-day generalization.
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch import nn

WINDOW = 0.1
PAYLOAD = [f'b{i}' for i in range(8)]
FEATURES = ['log_count', 'log_bus_count', 'bus_ids', 'iat_mean', 'iat_std',
            'dlc_mean', 'dlc_std', 'unknown_id', 'log_count_ratio'] + [
                f'{b}_{stat}' for b in PAYLOAD for stat in ('mean', 'std')]


def file_hash(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def parse_row(row):
    """Strict HCRL variable-DLC parsing, including padded CSV variants."""
    timestamp, can_id, dlc = float(row[0]), int(row[1], 16), int(row[2])
    if not np.isfinite(timestamp) or not 0 <= can_id <= 0x7ff or not 0 <= dlc <= 8:
        raise ValueError('Invalid classic standard CAN header')
    if row[-1].strip() not in ('R', 'T') or len(row) < 4 + dlc:
        raise ValueError('Missing payload or label')
    payload = [int(v, 16) for v in row[3:3 + dlc]]
    if any(v < 0 or v > 255 for v in payload):
        raise ValueError('Invalid byte')
    return [timestamp, can_id, dlc, *payload, *([0] * (8 - dlc)), int(row[-1].strip() == 'T')]


def read_capture(path):
    chunks, rows = [], []
    with open(path, newline='') as stream:
        for line_no, row in enumerate(csv.reader(stream), 1):
            try:
                rows.append(parse_row(row))
            except (ValueError, IndexError) as exc:
                raise ValueError(f'{path}:{line_no}: {exc}') from exc
            if len(rows) >= 100000:
                chunks.append(pd.DataFrame(rows, columns=['time', 'id', 'dlc', *PAYLOAD, 'label']))
                rows = []
    if rows:
        chunks.append(pd.DataFrame(rows, columns=['time', 'id', 'dlc', *PAYLOAD, 'label']))
    df = pd.concat(chunks, ignore_index=True)
    for column in ['dlc', *PAYLOAD, 'label']:
        df[column] = df[column].astype(np.uint8)
    df['id'] = df['id'].astype(np.uint16)
    return df


def remove_cross_capture_duplicates(captures):
    """Exclude shared exact frames from ALL captures, not just later copies.

    Hashes find candidates only; full field comparison verifies duplicates.
    Labels are excluded from the key so conflicting annotations cannot leak.
    """
    keys = ['time', 'id', 'dlc', *PAYLOAD]
    summaries = []
    for source, frame in captures.items():
        summaries.append(pd.DataFrame({'hash': pd.util.hash_pandas_object(frame[keys], index=False),
                                      'source': source}))
    summary = pd.concat(summaries, ignore_index=True)
    shared = summary.groupby('hash', sort=False).source.nunique()
    shared = shared.index[shared > 1]
    candidates = []
    for source, frame in captures.items():
        hashes = pd.util.hash_pandas_object(frame[keys], index=False)
        candidate = frame.loc[hashes.isin(shared), keys].copy()
        candidate['source'] = source
        candidates.append(candidate)
    exact = pd.concat(candidates).groupby(keys, sort=False).source.nunique()
    exact = exact[exact > 1].index
    result, removed = {}, {}
    for source, frame in captures.items():
        mask = pd.MultiIndex.from_frame(frame[keys]).isin(exact)
        removed[source] = int(mask.sum())
        result[source] = frame.loc[~mask].reset_index(drop=True)
    return result, removed


def partition_frames(frame, purge_seconds=2.0):
    """Split each continuous capture by elapsed time, with boundary purges.

    60% train, 15% validation, 10% calibration, 15% sealed test.
    Gaps over 5 seconds and backwards time start new sessions.
    """
    frame = frame.copy()
    delta = frame.time.diff()
    frame['session'] = ((delta > 5) | (delta < 0)).cumsum()
    frame['split'] = 'purged'
    for _, group in frame.groupby('session', sort=False):
        start, end = group.time.min(), group.time.max()
        boundaries = start + (end - start) * np.array([0, .60, .75, .85, 1])
        for i, name in enumerate(('train', 'validation', 'calibration', 'test')):
            lo = boundaries[i] + (purge_seconds if i else 0)
            hi = boundaries[i + 1] - (purge_seconds if i < 3 else 0)
            selected = group.index[(group.time >= lo) & (group.time <= hi)]
            frame.loc[selected, 'split'] = name
    return frame


def aggregate_windows(frame):
    """Causal completed-window features; no lookahead, no history warmup loss."""
    frame = frame.copy()
    frame['window'] = np.floor(frame.time / WINDOW).astype(np.int64)
    keys = ['session', 'split', 'window', 'id']
    # IAT is local to the completed window, never across partitions or gaps.
    frame['iat'] = frame.groupby(keys, sort=False).time.diff()
    grouped = frame.groupby(keys, sort=True)
    result = grouped.agg(count=('time', 'size'), iat_mean=('iat', 'mean'),
                         iat_std=('iat', 'std'), dlc_mean=('dlc', 'mean'),
                         dlc_std=('dlc', 'std'), label=('label', 'max'))
    for i, byte in enumerate(PAYLOAD):
        frame.loc[frame.dlc <= i, byte] = np.nan
        result[f'{byte}_mean'] = grouped[byte].mean() / 255
        result[f'{byte}_std'] = grouped[byte].std() / 255
    bus = frame.groupby(keys[:-1]).agg(bus_count=('time', 'size'), bus_ids=('id', 'nunique'))
    result = result.join(bus).reset_index().fillna(0)
    result['log_count'] = np.log1p(result['count'])
    result['log_bus_count'] = np.log1p(result.bus_count)
    result['iat_mean'] /= WINDOW
    result['iat_std'] /= WINDOW
    result['dlc_mean'] /= 8
    result['dlc_std'] /= 8
    return result


def fit_profile(train):
    benign = train[train.label == 0]
    return {int(k): float(v) for k, v in benign.groupby('id')['count'].median().items()}


def feature_matrix(table, profile):
    table = table.copy()
    baseline = table.id.map(profile)
    table['unknown_id'] = baseline.isna().astype(float)
    table['log_count_ratio'] = np.log1p(table['count'] / baseline.fillna(1).clip(lower=1))
    return table[FEATURES].to_numpy(dtype=np.float32)


class CompactMLP(nn.Module):
    def __init__(self, inputs=len(FEATURES), hidden=64):
        super().__init__()
        self.layers = nn.Sequential(nn.Linear(inputs, hidden), nn.ReLU(),
                                    nn.Linear(hidden, hidden // 2), nn.ReLU(),
                                    nn.Linear(hidden // 2, 1))

    def forward(self, x):
        return self.layers(x).squeeze(-1)


class EdgePredictor:
    """CPU artifact loader; caller supplies completed-window aggregates."""
    def __init__(self, directory):
        directory = Path(directory)
        self.metadata = json.loads((directory / 'metadata.json').read_text())
        if self.metadata['features'] != FEATURES:
            raise ValueError('Feature schema mismatch')
        self.profile = {int(k): v for k, v in self.metadata['profile'].items()}
        self.mean = np.asarray(self.metadata['mean'], dtype=np.float32)
        self.scale = np.asarray(self.metadata['scale'], dtype=np.float32)
        self.model = torch.jit.load(str(directory / 'model.ts'), map_location='cpu').eval()

    def score(self, windows):
        x = (feature_matrix(windows, self.profile) - self.mean) / self.scale
        with torch.inference_mode():
            return self.model(torch.from_numpy(x)).numpy()

    def predict(self, windows):
        return self.score(windows) > self.metadata['threshold']


class WindowAccumulator:
    """Bounded-memory online feature extraction; emits completed windows only.

    Input is a timestamp, standard CAN ID and the actual (unpadded) byte payload.
    A caller should reset this object between independent recording sessions.
    """
    def __init__(self):
        self.window = None
        self.last_time = None
        self.states = {}

    def push(self, timestamp, can_id, payload):
        if not np.isfinite(timestamp) or not 0 <= can_id <= 0x7ff or len(payload) > 8:
            raise ValueError('Invalid CAN frame')
        if any(not isinstance(v, (int, np.integer)) or not 0 <= v <= 255 for v in payload):
            raise ValueError('Invalid payload')
        if self.last_time is not None and timestamp < self.last_time:
            raise ValueError('Time went backwards; reset at session boundary')
        window = int(np.floor(timestamp / WINDOW))
        emitted = None
        if self.window is not None and window != self.window:
            emitted = self.finish()
        self.window, self.last_time = window, timestamp
        state = self.states.setdefault(can_id, {'n': 0, 'last': None, 'iat': 0., 'iat2': 0.,
                                                'dlc': 0., 'dlc2': 0., 'sum': np.zeros(8),
                                                'sum2': np.zeros(8), 'valid': np.zeros(8)})
        if state['last'] is not None:
            delta = timestamp - state['last']
            state['iat'] += delta
            state['iat2'] += delta * delta
        state['last'] = timestamp
        state['n'] += 1
        dlc = len(payload)
        state['dlc'] += dlc
        state['dlc2'] += dlc * dlc
        values = np.asarray(payload, dtype=np.float64)
        state['sum'][:dlc] += values
        state['sum2'][:dlc] += values * values
        state['valid'][:dlc] += 1
        return emitted

    @staticmethod
    def _std(total, squared, count):
        return np.sqrt(max(0., (squared - total * total / count) / (count - 1))) if count > 1 else 0.

    def finish(self):
        """Flush current window. At capture EOF this may be a partial window."""
        rows = []
        bus_count = sum(s['n'] for s in self.states.values())
        for can_id, state in sorted(self.states.items()):
            n = state['n']
            row = {'id': can_id, 'window': self.window, 'count': n,
                   'log_count': np.log1p(n), 'log_bus_count': np.log1p(bus_count),
                   'bus_ids': len(self.states), 'iat_mean': state['iat'] / max(1, n - 1) / WINDOW,
                   'iat_std': self._std(state['iat'], state['iat2'], n - 1) / WINDOW,
                   'dlc_mean': state['dlc'] / n / 8,
                   'dlc_std': self._std(state['dlc'], state['dlc2'], n) / 8}
            for i, byte in enumerate(PAYLOAD):
                row[f'{byte}_mean'] = state['sum'][i] / max(1, state['valid'][i]) / 255
                row[f'{byte}_std'] = self._std(state['sum'][i], state['sum2'][i], state['valid'][i]) / 255
            rows.append(row)
        self.states = {}
        return pd.DataFrame(rows)
