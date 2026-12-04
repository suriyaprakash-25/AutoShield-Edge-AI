import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from edge_v2 import (PAYLOAD, aggregate_windows, feature_matrix, fit_profile,
                     parse_row, partition_frames, remove_cross_capture_duplicates, WindowAccumulator)
from train_edge_v2 import choose_threshold, prepare_external
from calibrate_edge_v2 import recall_constrained_threshold


def frames(times, labels=None):
    return pd.DataFrame({'time': times, 'id': 256, 'dlc': 2,
                         **{b: (255 if b == 'b1' else 0) for b in PAYLOAD},
                         'label': labels if labels is not None else 0})


def test_strict_parser_preserves_short_dlc_and_rejects_invalid_bytes():
    assert parse_row(['1', '100', '2', '00', 'ff', 'T']) == [1, 256, 2, 0, 255, 0, 0, 0, 0, 0, 0, 1]
    with pytest.raises(ValueError):
        parse_row(['1', '100', '1', '100', 'R'])
    with pytest.raises(ValueError):
        parse_row(['nan', '100', '0', 'R'])


def test_exact_duplicates_removed_from_both_captures_even_with_conflicting_labels():
    a, b = frames([1., 2.]), frames([2., 3.], [1, 0])
    result, removed = remove_cross_capture_duplicates({'a': a, 'b': b})
    assert removed == {'a': 1, 'b': 1}
    assert result['a'].time.tolist() == [1.]
    assert result['b'].time.tolist() == [3.]


def test_split_purges_boundaries_and_resets_sessions():
    data = frames(np.r_[np.arange(0, 100, .01), np.arange(200, 300, .01)])
    result = partition_frames(data)
    assert result.session.nunique() == 2
    for _, group in result.groupby('session'):
        for first, second in zip(['train', 'validation', 'calibration'], ['validation', 'calibration', 'test']):
            assert group[group.split == second].time.min() - group[group.split == first].time.max() >= 4


def test_no_warmup_drop_no_label_feature_and_no_padding_payload():
    data = frames([1.01, 1.02, 1.11], [0, 1, 0])
    data['session'], data['split'] = 0, 'train'
    table = aggregate_windows(data)
    assert table['count'].sum() == 3
    assert len(table) == 2
    assert table.label.tolist() == [1, 0]
    assert table.b1_mean.tolist() == [1., 1.]
    assert table.b2_mean.tolist() == [0., 0.]
    profile = fit_profile(table)
    first = feature_matrix(table, profile)
    table['label'] = 1 - table.label
    np.testing.assert_array_equal(first, feature_matrix(table, profile))


def test_threshold_respects_ties_and_ignores_attack_score_for_calibration():
    labels = np.r_[np.zeros(1000), 1]
    scores = np.r_[np.ones(1000), 100]
    threshold = choose_threshold(labels, scores)
    assert threshold == 1
    assert not np.any(scores[:1000] > threshold)


def test_online_offline_features_match_variable_dlc_interleaved_ids():
    rng = np.random.default_rng(17)
    times = 100 + np.arange(1000) * .0011
    data = frames(times)
    data['id'] = rng.choice([100, 200, 300], len(data))
    data['dlc'] = rng.integers(0, 9, len(data))
    for b in PAYLOAD:
        data[b] = rng.integers(0, 256, len(data))
    data['session'], data['split'] = 0, 'test'
    offline = aggregate_windows(data).sort_values(['window', 'id'])
    online, accumulator = [], WindowAccumulator()
    for row in data.itertuples():
        emitted = accumulator.push(row.time, row.id, [getattr(row, b) for b in PAYLOAD][:row.dlc])
        if emitted is not None:
            online.append(emitted)
    online.append(accumulator.finish())
    online = pd.concat(online).sort_values(['window', 'id'])
    np.testing.assert_allclose(feature_matrix(online, {100: 20}),
                               feature_matrix(offline, {100: 20}), atol=1e-6, rtol=1e-6)
    with pytest.raises(ValueError):
        accumulator.push(0, 100, [])


def test_truncated_final_normal_record_is_quarantined_not_silently_used(tmp_path):
    import json
    raw = tmp_path / 'raw' / 'normal_run_data'
    raw.mkdir(parents=True)
    output = tmp_path / 'out'
    output.mkdir()
    (output / 'data_manifest.json').write_text('{}')
    (raw / 'normal_run_data.txt').write_text(
        'Timestamp: 1.01 ID: 0100 000 DLC: 2 00 ff\nTimestamp: 1.02 ')
    prepare_external(raw.parent, output)
    manifest = json.loads((output / 'data_manifest.json').read_text())
    assert manifest['external_normal']['frames'] == 1
    assert manifest['external_normal']['quarantined'] == [{'line': 2, 'reason': 'truncated final record'}]
    (raw / 'normal_run_data.txt').write_text('broken record\n')
    with pytest.raises(ValueError, match='Invalid normal line'):
        prepare_external(raw.parent, output)


def test_recall_calibration_handles_float32_ties_and_uses_worst_scenario():
    scores = np.array([1, 1, 2, 3, 100], dtype=np.float32)
    labels = np.array([1, 1, 1, 1, 0])
    sources = np.array(['a', 'a', 'b', 'b', 'a'])
    threshold, _ = recall_constrained_threshold(labels, scores, sources, minimum_recall=1.)
    assert np.all(scores[labels == 1] > threshold)
    assert threshold < 1
