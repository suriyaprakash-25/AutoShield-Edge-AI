"""
AutoShield Edge AI — HCRL Dataset Normalizer
=============================================
Converts the raw HCRL Car Hacking Dataset files (no header, lowercase hex)
into the pipeline schema: Timestamp, CAN_ID, DLC, DATA0-7, Flag

Source files expected in data/_hcrl_raw/:
  DoS_dataset.csv    — DoS attack (ID 0000 flood)
  Fuzzy_dataset.csv  — Fuzzy attack (random IDs + payloads)
  RPM_dataset.csv    — RPM spoofing (ID 0316 repeating constant payload)
  gear_dataset.csv   — Gear spoofing (ID 043f repeating constant payload)

Outputs (written to data/):
  can_normal.csv  — independent attack-free recording when available
  can_dos.csv     — Full DoS_dataset.csv with header
  can_fuzzy.csv   — Full Fuzzy_dataset.csv with header
  can_spoof_rpm.csv / can_spoof_gear.csv — separate recording sessions

Run from src/:
  python normalize_hcrl.py
  python normalize_hcrl.py --raw-dir ../data/_hcrl_raw --out-dir ../data
"""

import argparse
import csv
import os
import re
import time

import pandas as pd

COLS = ["Timestamp", "CAN_ID", "DLC"] + [f"DATA{i}" for i in range(8)] + ["Flag"]


def _parse_hcrl_fields(fields: list[str]) -> dict | None:
    """Parse a raw row whose number of DATA fields follows DLC.

    The original fuzzy capture contains short-DLC rows without empty DATA
    placeholders. Reading it into a fixed 12-column table shifts ``Flag`` and
    silently drops those rows, so parse from both ends instead.
    """
    if len(fields) < 4:
        return None
    try:
        dlc = int(fields[2].strip())
    except ValueError:
        return None
    if not 0 <= dlc <= 8:
        return None
    flag = fields[-1].strip().upper()
    if flag not in {"R", "T"}:
        return None
    payload = [value.strip().upper().zfill(2) for value in fields[3:-1][:dlc]]
    if len(payload) != dlc:
        return None
    payload.extend(["00"] * (8 - dlc))
    values = [fields[0].strip(), fields[1].strip().upper().zfill(4), str(dlc), *payload, flag]
    return dict(zip(COLS, values))


def read_hcrl(path: str, chunksize: int = 500_000):
    """Read raw HCRL CSV without losing variable-DLC frames."""
    rows: list[dict] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as stream:
        for fields in csv.reader(stream):
            row = _parse_hcrl_fields(fields)
            if row is None:
                continue
            rows.append(row)
            if len(rows) >= chunksize:
                yield pd.DataFrame.from_records(rows, columns=COLS)
                rows = []
    if rows:
        yield pd.DataFrame.from_records(rows, columns=COLS)


_NORMAL_LINE = re.compile(
    r"Timestamp:\s*(?P<timestamp>\S+)\s+ID:\s*(?P<can_id>[0-9A-Fa-f]+).*?"
    r"DLC:\s*(?P<dlc>\d+)\s*(?P<payload>.*)$"
)


def read_attack_free_text(path: str, chunksize: int = 500_000):
    """Parse the official HCRL attack-free text capture."""
    rows: list[dict] = []
    with open(path, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = _NORMAL_LINE.search(line)
            if not match:
                continue
            dlc = int(match.group("dlc"))
            if not 0 <= dlc <= 8:
                continue
            payload = [value.upper().zfill(2) for value in match.group("payload").split()[:dlc]]
            if len(payload) != dlc:
                continue
            payload.extend(["00"] * (8 - dlc))
            values = [
                match.group("timestamp"),
                match.group("can_id").upper().zfill(4),
                str(dlc),
                *payload,
                "R",
            ]
            rows.append(dict(zip(COLS, values)))
            if len(rows) >= chunksize:
                yield pd.DataFrame.from_records(rows, columns=COLS)
                rows = []
    if rows:
        yield pd.DataFrame.from_records(rows, columns=COLS)


def save_chunks(chunks, dst: str, label: str = ""):
    t0 = time.time()
    total = 0
    first = True
    for chunk in chunks:
        chunk[COLS].to_csv(dst, mode="w" if first else "a", header=first, index=False)
        first = False
        total += len(chunk)
    print(f"  {label}: {total:,} rows -> {os.path.basename(dst)}  [{time.time()-t0:.1f}s]")
    return total


def normalise_and_save(src: str, dst: str, flag_filter: str | None = None, label: str = ""):
    """Read src, optionally filter rows by Flag, write to dst with header."""
    t0 = time.time()
    total = 0
    first = True
    for chunk in read_hcrl(src):
        if flag_filter:
            chunk = chunk[chunk["Flag"] == flag_filter]
        if chunk.empty:
            continue
        chunk[COLS].to_csv(dst, mode="w" if first else "a", header=first, index=False)
        first = False
        total += len(chunk)
    print(f"  {label}: {total:,} rows -> {os.path.basename(dst)}  [{time.time()-t0:.1f}s]")
    return total


def merge_and_save(src_list: list[str], dst: str, label: str = ""):
    """Read multiple src files, merge, write to dst with header."""
    t0 = time.time()
    total = 0
    first = True
    for src in src_list:
        for chunk in read_hcrl(src):
            chunk[COLS].to_csv(dst, mode="w" if first else "a", header=first, index=False)
            first = False
            total += len(chunk)
    print(f"  {label}: {total:,} rows -> {os.path.basename(dst)}  [{time.time()-t0:.1f}s]")
    return total


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--raw-dir", default="../data/_hcrl_raw")
    p.add_argument("--out-dir", default="../data")
    return p.parse_args()


def main():
    args = parse_args()
    raw  = args.raw_dir
    out  = args.out_dir
    os.makedirs(out, exist_ok=True)

    dos_src   = os.path.join(raw, "DoS_dataset.csv")
    fuzzy_src = os.path.join(raw, "Fuzzy_dataset.csv")
    rpm_src   = os.path.join(raw, "RPM_dataset.csv")
    gear_src  = os.path.join(raw, "gear_dataset.csv")

    for path in [dos_src, fuzzy_src, rpm_src, gear_src]:
        if not os.path.exists(path):
            print(f"ERROR: {path} not found")
            return

    print("=" * 60)
    print("HCRL Dataset Normalizer")
    print("=" * 60)

    normal_text = os.path.join(raw, "normal_run_data", "normal_run_data.txt")
    if os.path.exists(normal_text):
        print("\nConverting independent attack-free normal recording...")
        save_chunks(
            read_attack_free_text(normal_text),
            os.path.join(out, "can_normal.csv"),
            label="Normal (independent recording)",
        )
    else:
        print("\nWARNING: independent normal capture missing; using R rows from DoS recording.")
        normalise_and_save(
            dos_src,
            os.path.join(out, "can_normal.csv"),
            flag_filter="R",
            label="Normal (same-session fallback)",
        )

    # DoS dataset — full file
    print("\nConverting DoS dataset...")
    normalise_and_save(dos_src, os.path.join(out, "can_dos.csv"),
                       label="DoS")

    # Fuzzy dataset — full file
    print("\nConverting Fuzzy dataset...")
    normalise_and_save(fuzzy_src, os.path.join(out, "can_fuzzy.csv"),
                       label="Fuzzy")

    # RPM and gear are separate recordings. Keep them separate so temporal
    # sequences never cross an artificial session boundary.
    print("\nConverting spoofing recordings separately...")
    normalise_and_save(
        rpm_src,
        os.path.join(out, "can_spoof_rpm.csv"),
        label="Spoof (RPM)",
    )
    normalise_and_save(
        gear_src,
        os.path.join(out, "can_spoof_gear.csv"),
        label="Spoof (gear)",
    )

    print("\nDone. Now run from src/:")
    print("  python train_edge_model.py --epochs 80")


if __name__ == "__main__":
    main()
