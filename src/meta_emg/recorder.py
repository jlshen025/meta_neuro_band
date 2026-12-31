"""Reads recordings and accounts for their loss. Loss is measured, never hidden.

What else the band sent, its model's scores among it, and the labels of a prompted recording: `bandctl decode` and `bandctl labels --json`.
"""

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

BATCHES_PER_S = 128


@dataclass(frozen=True)
class Loss:
    received: int
    expected: int  # from the first batch to the last
    missing: int
    missing_fraction: float
    max_gap_us: float  # largest band-clock step between consecutive batches


def loss(sequences: np.ndarray, t_us: np.ndarray) -> Loss:
    if len(sequences) == 0:
        return Loss(0, 0, 0, 0.0, 0.0)
    # As EMGBatch.missed in samples.swift: the sequence wraps at 2^16 and starts again when the band powers its
    # sensors anew; then only the clock tells the gap.
    steps = np.diff(t_us.astype(np.int64))
    by_sequence = (np.diff(sequences.astype(np.int64)) - 1) & 0xFFFF
    by_clock = np.maximum(0, np.rint(steps / 1e6 * BATCHES_PER_S).astype(np.int64) - 1)
    missing = int(np.where(np.abs(by_sequence - by_clock) > BATCHES_PER_S, by_clock, by_sequence).sum())
    expected = len(sequences) + missing
    return Loss(len(sequences), expected, missing, missing / expected, float(steps.max()) if len(steps) else 0.0)


@dataclass(frozen=True)
class Recording:
    emg: np.ndarray  # uint16 [batch * 16 + i, channel], raw counts
    sequence: np.ndarray  # per batch
    t_us: np.ndarray  # per batch, band clock
    host_s: np.ndarray  # per batch, arrival time
    meta: dict
    events: list[dict]  # prompts and the band's own gestures; the latter also carry band_us, on the clock of t_us; see RecordedEvent in recording_writer.swift

    # The motion paired with each batch (fields sequence, t_us, xyz in raw counts); None if it wasn't recorded.
    accel: np.ndarray | None = None
    gyro: np.ndarray | None = None

    @property
    def microvolts_per_count(self) -> float:
        # Recordings made before it was stored come from a band with these settings.
        return self.meta.get("info", {}).get("emg_uv_per_count") or 5 / 380 / 2**16 * 1e6

    @property
    def gyro_dps(self) -> np.ndarray:
        """Per batch, °/s, less the bias measured before the recording; without one it is off by up to about 1 °/s."""
        return self.gyro["xyz"] * 0.07 - np.array(self.meta["info"].get("gyro_bias_dps") or (0, 0, 0))

    @property
    def loss(self) -> Loss:
        return loss(self.sequence, self.t_us)


# Written by Swift (swift/sources/collector_core/recording_writer.swift).
RECORD = np.dtype([("sequence", "<u8"), ("t_us", "<u8"), ("host_s", "<f8"), ("emg", "<u2", (16, 8))])
MOTION = [("sequence", "<u8"), ("t_us", "<u8"), ("xyz", "<i2", 3)]
MOTION_RECORD = np.dtype([("accel", MOTION), ("gyro", MOTION)])


def _records(path: Path, dtype: np.dtype) -> np.ndarray:
    return np.fromfile(path, dtype, count=path.stat().st_size // dtype.itemsize)  # a crash may leave a partial last record


def load(path: Path | str) -> Recording:
    """A recording made by bandctl or the collector (directory), or an older .npz."""
    path = Path(path)
    if path.is_dir():
        r = _records(path / "emg.bin", RECORD)
        accel = gyro = None
        if (path / "motion.bin").exists():
            m = _records(path / "motion.bin", MOTION_RECORD)
            r = r[: len(m)]  # after a crash the last batch may lack its motion
            accel, gyro = m["accel"], m["gyro"]
        meta = json.loads((path / "meta.json").read_text())
        lines = path / "events.jsonl"
        events = [json.loads(line) for line in lines.read_text().splitlines()] if lines.exists() else []
        return Recording(r["emg"].reshape(-1, 8), r["sequence"].astype(np.int64), r["t_us"].astype(np.int64), r["host_s"], meta, events, accel, gyro)
    with np.load(path) as z:
        return Recording(z["emg"], z["batch_sequence"], z["batch_t_us"], z["batch_host_s"], json.loads(str(z["meta"])), [])
