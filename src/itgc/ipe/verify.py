"""Independent verification of a run directory's evidence integrity."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from itgc.ipe.evidence_store import CHECKSUMS_FILE, EVIDENCE_DIR, sha256_file

MANIFEST = "run_manifest.json"


@dataclass
class VerifyReport:
    checked: int = 0
    failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures


def verify_run(run_dir: Path) -> VerifyReport:
    rep = VerifyReport()
    manifest_path = run_dir / MANIFEST
    if not manifest_path.exists():
        rep.failures.append(f"missing {MANIFEST}")
        return rep

    sidecar = run_dir / (MANIFEST + ".sha256")
    if sidecar.exists():
        expected = sidecar.read_text(encoding="utf-8").split()[0]
        if sha256_file(manifest_path) != expected:
            rep.failures.append(f"{MANIFEST} does not match {sidecar.name}")
    else:
        rep.failures.append(f"missing {sidecar.name}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for ev in manifest.get("evidence", []):
        path = run_dir / Path(*ev["raw_path"].split("/"))
        rep.checked += 1
        if not path.exists():
            rep.failures.append(f"{ev['evidence_id']}: missing {ev['raw_path']}")
        elif sha256_file(path) != ev["sha256"]:
            rep.failures.append(f"{ev['evidence_id']}: hash mismatch for {ev['raw_path']}")

    sums = run_dir / EVIDENCE_DIR / CHECKSUMS_FILE
    if sums.exists():
        for line in sums.read_text(encoding="utf-8").splitlines():
            digest, _, rel = line.partition("  ")
            p = run_dir / EVIDENCE_DIR / Path(*rel.split("/"))
            if not p.exists() or sha256_file(p) != digest:
                rep.failures.append(f"SHA256SUMS mismatch: {rel}")
    else:
        rep.failures.append(f"missing {EVIDENCE_DIR}/{CHECKSUMS_FILE}")
    return rep
