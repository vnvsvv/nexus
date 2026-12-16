"""Prepare reproducible nf-lite-1 training caches from UQ NetFlow CSVs."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.model_selection import train_test_split

from nexus_contracts import NfLite1
from .features import FEATURE_ORDER, from_dataset_row, DATASET_COUNTER_COLUMNS, RATE_FIELDS


def prepare(frame: pd.DataFrame) -> pd.DataFrame:
    """Discard malformed rows and use the same conversion as the gateway fixture."""
    required = [*DATASET_COUNTER_COLUMNS, "Label", "Attack"]
    rows = []
    for values in frame[required].itertuples(index=False, name=None):
        row = dict(zip(required, values, strict=True))
        if row["Label"] not in (0, 1, "0", "1") or pd.isna(row["Attack"]):
            continue
        try:
            vector = from_dataset_row(row)
        except (ValueError, OverflowError, TypeError):
            continue
        rows.append((*vector, int(row["Label"]), str(row["Attack"])))
    clean = pd.DataFrame(rows, columns=[*FEATURE_ORDER, "Label", "Attack"])
    integers = {key: "int64" for key in FEATURE_ORDER if NfLite1.model_fields[key].annotation is int}
    return clean.astype({**integers, "Label": "int8", "Attack": "string"})


def prepare_dataset(csv: Path, output: Path, chunk_size: int = 25000) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    names = ("train", "validation", "test")
    with TemporaryDirectory(dir=output.parent) as temp:
        scratch = Path(temp)
        ready = scratch / "ready"
        ready.mkdir()
        parts = []
        labels = []
        rows_read = 0
        for i, frame in enumerate(pd.read_csv(csv, usecols=[*DATASET_COUNTER_COLUMNS, "Label", "Attack"],
                                              chunksize=chunk_size, dtype=str)):
            rows_read += len(frame)
            clean = prepare(frame)
            if clean.empty:
                continue
            part = scratch / f"part-{i}.parquet"
            clean.to_parquet(part, index=False)
            parts.append(part)
            labels.append(clean["Label"].to_numpy())
        if not labels:
            raise ValueError("CSV contains no usable flows")
        y = np.concatenate(labels)
        if len(np.unique(y)) != 2:
            raise ValueError("Training requires both benign and attack flows")
        train, holdout = train_test_split(np.arange(len(y)), test_size=0.30, random_state=42, stratify=y)
        val, test = train_test_split(holdout, test_size=0.5, random_state=42, stratify=y[holdout])
        groups = np.empty(len(y), dtype="int8")
        counts = {}
        for code, (name, indices) in enumerate(zip(names, (train, val, test), strict=True)):
            groups[indices] = code
            attacks = int(y[indices].sum())
            counts[name] = {"rows": len(indices), "attack": attacks, "benign": len(indices) - attacks}

        train_rates = []
        offset = 0
        for part in parts:
            rates = pd.read_parquet(part, columns=list(RATE_FIELDS))
            train_rates.append(rates.loc[groups[offset:offset + len(rates)] == 0])
            offset += len(rates)
        caps = pd.concat(train_rates).quantile(0.9999)
        writers = {}
        try:
            offset = 0
            for part in parts:
                clean = pd.read_parquet(part)
                clean[list(RATE_FIELDS)] = clean[list(RATE_FIELDS)].clip(upper=caps, axis=1)
                codes = groups[offset:offset + len(clean)]
                offset += len(clean)
                for code, name in enumerate(names):
                    table = pa.Table.from_pandas(clean.loc[codes == code], preserve_index=False)
                    if name not in writers:
                        writers[name] = pq.ParquetWriter(ready / f"{name}.parquet", table.schema)
                    writers[name].write_table(table)
        finally:
            for writer in writers.values():
                writer.close()
        report = {"dataset": csv.name, "rows_read": rows_read, "rows_dropped": rows_read - len(y),
                  "random_state": 42, "features": list(FEATURE_ORDER), "rate_caps": caps.to_dict(),
                  "splits": counts}
        (ready / "preparation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        ready.rename(output)
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare_dataset(args.csv, args.output), indent=2))

