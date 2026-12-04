"""Exploratory stricter operating point fitted ONLY to calibration labels.

The original benchmark is already observed: these are reused-holdout results,
not a new independent confirmation. Model weights and original report stay fixed.
"""
import argparse
import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from edge_v2 import EdgePredictor
from train_edge_v2 import grouped_metrics, measure, save_json


def recall_constrained_threshold(labels, scores, sources, minimum_recall=.999):
    thresholds = {}
    for source in np.unique(sources):
        positives = np.sort(scores[(sources == source) & (labels == 1)])
        if not len(positives):
            raise ValueError(f'No positive calibration examples for {source}')
        allowed_misses = int(np.floor((1 - minimum_recall) * len(positives)))
        thresholds[str(source)] = float(np.nextafter(np.float32(positives[allowed_misses]), np.float32(-np.inf)))
    return min(thresholds.values()), thresholds


def calibrate(run, minimum_recall):
    predictor = EdgePredictor(run / 'model')
    table = pd.read_pickle(run / 'features.pkl')
    calibration = table[table.split == 'calibration'].reset_index(drop=True)
    scores = predictor.score(calibration)
    threshold, per_source = recall_constrained_threshold(
        calibration.label.to_numpy(), scores, calibration.source.to_numpy(), minimum_recall)
    out = run / 'recall_calibrated_model'
    out.mkdir(exist_ok=False)
    for name in ('model.ts', 'weights.pt'):
        shutil.copyfile(run / 'model' / name, out / name)
    metadata = predictor.metadata.copy()
    metadata.update(threshold=threshold, operating_point='calibration_per_scenario_recall_constraint',
                    minimum_calibration_recall=minimum_recall,
                    evaluation_status='exploratory_reused_holdout_requires_new_independent_data')
    save_json(out / 'metadata.json', metadata)
    # Freeze threshold before opening test or external-normal feature rows.
    save_json(run / 'recall_calibration_frozen.json', {'threshold': threshold,
              'per_scenario_threshold': per_source, 'minimum_recall': minimum_recall,
              'calibration': grouped_metrics(calibration, scores, threshold)})
    test = table[table.split == 'test'].reset_index(drop=True)
    report = {'status': 'exploratory_reused_holdout_requires_new_independent_data',
              'threshold': threshold, 'weights_unchanged': True,
              'test_reused': grouped_metrics(test, predictor.score(test), threshold)}
    external = pd.read_pickle(run / 'external_normal.pkl')
    report['external_normal_reused'] = measure(external.label.to_numpy(), predictor.score(external), threshold)
    save_json(run / 'recall_calibrated_report.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('run', type=Path)
    parser.add_argument('--minimum-recall', type=float, default=.999)
    args = parser.parse_args()
    if not 0 < args.minimum_recall <= 1:
        parser.error('minimum-recall must be in (0, 1]')
    calibrate(args.run, args.minimum_recall)
