"""Crash-safe checkpoint/resume state.

Design: the combo stream is deterministic (users outer loop, passwords
inner loop). Batches are handed out in index order; the checkpoint keeps
a *watermark* — the number of leading combos that are fully done. On
resume the engine skips that prefix with ``itertools.islice``, so RAM
stays O(1) even at 1,000,000 tries (no digest set, no pair list).

State is written atomically (tmp file + ``os.replace``) every batch,
so a kill/power-loss mid-write can never corrupt the checkpoint.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Optional, Set


class Checkpoint:
    """Tracks completed batch ranges and persists the resume watermark."""

    def __init__(self, path: Path, meta: Optional[dict] = None):
        self.path = Path(path)
        self.meta = dict(meta or {})
        self.next_index = 0          # watermark: leading combos fully done
        self.done = 0                # attempts completed across all runs
        self.success = 0
        self.fail = 0
        self.unknown = 0
        self.errors = 0
        self._next_batch = 0         # id of the next contiguous batch
        self._done_batches: Set[int] = set()
        self._batch_sizes = {}

    # ---------------------------------------------------------------- load
    def load(self) -> int:
        """Load state.json if present. Returns the resume watermark."""
        if not self.path.exists():
            return 0
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return 0
        self.next_index = int(data.get("next_index", 0))
        self.done = int(data.get("done", 0))
        self.success = int(data.get("success", 0))
        self.fail = int(data.get("fail", 0))
        self.unknown = int(data.get("unknown", 0))
        self.errors = int(data.get("errors", 0))
        if data.get("meta"):
            self.meta.update(data["meta"])
        return self.next_index

    # ---------------------------------------------------------------- batch
    def complete_batch(self, batch_id: int, size: int, deltas: dict) -> int:
        """Mark one batch done; advances the watermark when contiguous."""
        for key in ("success", "fail", "unknown", "errors"):
            setattr(self, key, getattr(self, key) + int(deltas.get(key, 0)))
        self.done += int(deltas.get("done", size))
        self._done_batches.add(batch_id)
        self._batch_sizes[batch_id] = size
        while self._next_batch in self._done_batches:
            self._done_batches.discard(self._next_batch)
            self.next_index += self._batch_sizes.pop(self._next_batch)
            self._next_batch += 1
        return self.next_index

    # ---------------------------------------------------------------- save
    def save(self, extra: Optional[dict] = None) -> None:
        """Atomically persist state (tmp file + os.replace)."""
        payload = {
            "next_index": self.next_index,
            "done": self.done,
            "success": self.success,
            "fail": self.fail,
            "unknown": self.unknown,
            "errors": self.errors,
            "meta": {**self.meta, **(extra or {})},
            "ts": time.time(),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
