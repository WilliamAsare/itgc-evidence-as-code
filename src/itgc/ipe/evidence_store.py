"""Evidence store: the only way raw data enters a run.

Raw bytes are written to disk exactly as received, before parsing, and hashed.
Adapters cannot hand records to a control without going through capture(), so
every population in a workpaper traces back to a hashed file.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from itgc.ipe.models import EvidenceRecord

EVIDENCE_DIR = "evidence"
CHECKSUMS_FILE = "SHA256SUMS"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class EvidenceStore:
    def __init__(self, run_dir: Path, mode: str) -> None:
        self.run_dir = run_dir
        self.mode = mode
        self._records: list[EvidenceRecord] = []
        self.frozen = False  # set once checksums and the manifest are written
        (run_dir / EVIDENCE_DIR).mkdir(parents=True, exist_ok=True)

    @property
    def records(self) -> list[EvidenceRecord]:
        return list(self._records)

    def get(self, evidence_id: str) -> EvidenceRecord:
        for r in self._records:
            if r.evidence_id == evidence_id:
                return r
        raise KeyError(evidence_id)

    def capture(
        self,
        *,
        relpath: str,
        raw: bytes,
        source_system: str,
        adapter: str,
        call: str,
        parameters: dict[str, Any],
        started_at: datetime,
        completed_at: datetime,
        record_count: int,
        source_as_of: datetime | None = None,
        caller_identity: str | None = None,
        provided_by: str | None = None,
        notes: str = "",
    ) -> EvidenceRecord:
        if self.frozen:
            raise RuntimeError(f"evidence is frozen; {relpath} must be collected before "
                               "checksums and the manifest are written")
        rel = PurePosixPath(EVIDENCE_DIR) / PurePosixPath(relpath)
        if ".." in rel.parts:
            raise ValueError(f"evidence path escapes the run directory: {relpath}")
        dest = self.run_dir / Path(*rel.parts)
        n = 1
        while dest.exists():  # write-once: never overwrite; keep both extractions
            n += 1
            rel = rel.with_name(f"{PurePosixPath(relpath).stem}.{n}{rel.suffix}")
            dest = self.run_dir / Path(*rel.parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        record = EvidenceRecord(
            evidence_id=f"E-{len(self._records) + 1:03d}",
            source_system=source_system,
            adapter=adapter,
            call=call,
            parameters=parameters,
            started_at=started_at,
            completed_at=completed_at,
            record_count=record_count,
            raw_path=str(rel),
            sha256=sha256_bytes(raw),
            size_bytes=len(raw),
            mode=self.mode,
            source_as_of=source_as_of,
            caller_identity=caller_identity,
            provided_by=provided_by,
            notes=notes,
        )
        self._records.append(record)
        return record

    def tag(self, record: EvidenceRecord, control_id: str) -> None:
        if control_id not in record.controls:
            record.controls.append(control_id)

    active_control: str | None = None
    """Set by the runner while a control collects, so shared evidence is attributed."""

    def tag_active(self, record: EvidenceRecord) -> None:
        if self.active_control:
            self.tag(record, self.active_control)

    def for_control(self, control_id: str) -> list[EvidenceRecord]:
        return [r for r in self._records if control_id in r.controls]

    def write_checksums(self) -> Path:
        """Write a sha256sum-compatible file so evidence can be verified without this tool."""
        lines = []
        for r in self._records:
            inner = PurePosixPath(r.raw_path).relative_to(EVIDENCE_DIR)
            lines.append(f"{r.sha256}  {inner}\n")
        path = self.run_dir / EVIDENCE_DIR / CHECKSUMS_FILE
        path.write_bytes("".join(lines).encode("utf-8"))
        return path


def json_bytes(obj: Any) -> bytes:
    """Canonical JSON serialization used for API responses saved as evidence."""

    def default(o: Any) -> Any:
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, bytes):
            return o.decode("utf-8", errors="replace")
        raise TypeError(f"not JSON serializable: {type(o).__name__}")

    return (json.dumps(obj, indent=2, sort_keys=True, default=default) + "\n").encode("utf-8")
