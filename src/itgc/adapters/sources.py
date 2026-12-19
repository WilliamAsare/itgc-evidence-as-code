"""Builds the set of data sources for a run (live or demo)."""

from __future__ import annotations

from dataclasses import dataclass, fields
from pathlib import Path

from itgc.adapters.aws_iam import AwsIamDirectory, FixtureAwsTransport, LiveAwsTransport
from itgc.adapters.capabilities import (
    AccessReviewSource,
    HRSystem,
    IdentityDirectory,
    IdentityMapSource,
)
from itgc.adapters.csv_reports import AccessReviewCsv, CsvReport, HrCsv, IdentityMapCsv
from itgc.config import RunConfig
from itgc.ipe.evidence_store import EvidenceStore


class MissingSourceError(RuntimeError):
    pass


@dataclass
class SourceBundle:
    identity: IdentityDirectory | None = None
    hr: HRSystem | None = None
    identity_map: IdentityMapSource | None = None
    access_reviews: AccessReviewSource | None = None

    def require(self, names: tuple[str, ...], control_id: str) -> None:
        known = {f.name for f in fields(self)}
        missing = [n for n in names if n not in known or getattr(self, n) is None]
        if missing:
            raise MissingSourceError(
                f"{control_id} needs source(s) {', '.join(missing)}; "
                "configure them under `sources:` / `aws:` in the config file"
            )


def _csv(cfg: RunConfig, p: Path | None, store: EvidenceStore, rel: str) -> CsvReport | None:
    path = cfg.resolve(p)
    return CsvReport(path, store, rel) if path else None


def build_sources(cfg: RunConfig, store: EvidenceStore, *, demo: bool) -> SourceBundle:
    if demo:
        transport: FixtureAwsTransport | LiveAwsTransport = FixtureAwsTransport(
            cfg.base_dir / "aws"
        )
    else:
        transport = LiveAwsTransport(cfg.aws.profile, cfg.aws.region)
    s = cfg.sources
    hr = _csv(cfg, s.hr_roster, store, "client/hr_roster.csv")
    idmap = _csv(cfg, s.identity_map, store, "client/identity_map.csv")
    rh = _csv(cfg, s.access_review_header, store, "client/access_review_header.csv")
    rl = _csv(cfg, s.access_review_lines, store, "client/access_review_lines.csv")
    return SourceBundle(
        identity=AwsIamDirectory(transport, store),
        hr=HrCsv(hr) if hr else None,
        identity_map=IdentityMapCsv(idmap) if idmap else None,
        access_reviews=AccessReviewCsv(rh, rl) if rh and rl else None,
    )
