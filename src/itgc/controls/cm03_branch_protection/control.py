"""CM-03 Branch protection and deployment configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, time
from typing import TYPE_CHECKING, Any

from itgc.adapters.capabilities import AuditEvent, AuditLog, BranchSettings, Repository
from itgc.controls._shared.changes import repo_scope_check
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod, GitHubConfig
    from itgc.engine.context import RunContext

GH_REPO = "GitHub::Repository"
OVERRIDE = "protected_branch.policy_override"
CHANGE_PREFIXES = ("protected_branch.", "repository_ruleset.", "org.ruleset", "ruleset.")


@dataclass
class Protection:
    """Effective protection of one branch: classic protection plus active rulesets."""

    sources: list[str] = field(default_factory=list)
    approvals: int = 0
    stale_dismissed: bool = False
    admins_enforced: bool | None = None  # None: no classic protection
    bypass: list[str] = field(default_factory=list)
    force_push_blocked: bool = False
    deletion_blocked: bool = False
    status_checks: list[str] = field(default_factory=list)

    @property
    def protected(self) -> bool:
        return bool(self.sources)


def _actor(a: dict[str, Any]) -> str:
    kind = a.get("actor_type", "?")
    ident = a.get("actor_id")
    if kind == "RepositoryRole":
        ident = {1: "read", 2: "triage", 3: "write", 4: "maintain", 5: "admin"}.get(
            ident if isinstance(ident, int) else -1, ident)
    mode = a.get("bypass_mode", "always")
    return f"{kind} {ident} ({mode})" if ident is not None else f"{kind} ({mode})"


def effective(s: BranchSettings) -> Protection:
    p = Protection()
    c = s.classic
    if c:
        p.sources.append("classic branch protection")
        rpr = c.get("required_pull_request_reviews")
        if rpr:
            p.approvals = int(rpr.get("required_approving_review_count", 0))
            p.stale_dismissed = bool(rpr.get("dismiss_stale_reviews")
                                     or rpr.get("require_last_push_approval"))
            allow = rpr.get("bypass_pull_request_allowances") or {}
            p.bypass += [f"{k[:-1]} {x.get('login') or x.get('slug') or x.get('name')} "
                         "(pull request reviews)"
                         for k in ("users", "teams", "apps") for x in allow.get(k, [])]
        p.admins_enforced = bool((c.get("enforce_admins") or {}).get("enabled"))
        p.force_push_blocked = not (c.get("allow_force_pushes") or {}).get("enabled", False)
        p.deletion_blocked = not (c.get("allow_deletions") or {}).get("enabled", False)
        rsc = c.get("required_status_checks") or {}
        p.status_checks += list(rsc.get("contexts") or [])
        p.status_checks += [x["context"] for x in rsc.get("checks") or []]
    details = {int(r["id"]): r for r in s.rulesets if "id" in r}
    used: set[int] = set()
    for rule in s.effective_rules:
        rid = rule.get("ruleset_id")
        if isinstance(rid, int):
            used.add(rid)
        kind, params = rule.get("type"), rule.get("parameters") or {}
        if kind == "pull_request":
            p.approvals = max(p.approvals, int(params.get("required_approving_review_count", 0)))
            p.stale_dismissed |= bool(params.get("dismiss_stale_reviews_on_push")
                                      or params.get("require_last_push_approval"))
        elif kind == "non_fast_forward":
            p.force_push_blocked = True
        elif kind == "deletion":
            p.deletion_blocked = True
        elif kind == "required_status_checks":
            p.status_checks += [x["context"] for x in params.get("required_status_checks", [])]
    for rid in sorted(used):
        d = details.get(rid, {})
        p.sources.append(f"ruleset {d.get('name', rid)} ({d.get('source_type', 'unknown')})")
        p.bypass += [f"{_actor(a)} via ruleset {d.get('name', rid)}"
                     for a in d.get("bypass_actors") or []]
    p.status_checks = sorted(set(p.status_checks))
    return p


@dataclass
class CM03Populations:
    repositories: Sourced[list[Repository]]
    settings: dict[str, Sourced[BranchSettings]]
    audit: Sourced[AuditLog]
    period: AuditPeriod
    gh: GitHubConfig

    def protection(self, repo: str) -> Protection:
        return effective(self.settings[repo].value)

    def repo_events(self, repo: str) -> list[AuditEvent]:
        return [e for e in self.audit.value.events if repo in e.targets(GH_REPO)
                and e.event_name.startswith(CHANGE_PREFIXES)]


def _sentence(parts: list[str]) -> str:
    text = "; ".join(parts)
    return text[:1].upper() + text[1:] + "."


def _fmt(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


@register_control
class CM03BranchProtection(Control[CM03Populations]):
    requires = ("code_host",)

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> CM03Populations:
        assert sources.code_host
        gh, cfg = sources.code_host, ctx.config
        start = datetime.combine(cfg.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(cfg.period.end, time.max, tzinfo=UTC)
        branch = cfg.github.production_branch
        return CM03Populations(
            repositories=gh.repositories(),
            settings={r: gh.branch_settings(r, branch) for r in cfg.github.production_repos},
            audit=gh.org_audit_log(start, end),  # same window as AC-04: shared evidence
            period=cfg.period,
            gh=cfg.github,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: CM03Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [
            repo_scope_check("IPE-CM03-01", d.ipe_checks[0].description, pops.repositories,
                             list(pops.settings), pops.gh.production_topic),
            self._ipe_visible(pops), self._ipe_rulesets(pops), self._ipe_changes(pops)]

    def _refs(self, pops: CM03Populations) -> list[str]:
        return [s.evidence.evidence_id for s in pops.settings.values()]

    def _result(self, check: int, population: str, a: str, b: str, n: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[check]
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=n, count_b=n,
            matched=n - len({x.key for x in diffs}), differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_visible(self, pops: CM03Populations) -> IPECheckResult:
        diffs = []
        for repo, src in pops.settings.items():
            s = src.value
            for label, status, ok in (("classic protection", s.classic_status, (200, 404)),
                                      ("branch rules", s.rules_status, (200,)),
                                      ("rulesets", s.rulesets_status, (200,))):
                if status not in ok:
                    diffs.append(Difference(repo, f"{label} not visible",
                                            f"HTTP {status}: the token cannot read this setting"))
            for r in s.rulesets:
                if "bypass_actors" not in r:
                    diffs.append(Difference(repo, "Ruleset bypass actors not visible",
                                            f"ruleset {r.get('name', r.get('id'))}"))
        return self._result(1, "Branch protection settings", "Protection endpoints per branch",
                            "HTTP status and fields returned", len(pops.settings), diffs,
                            self._refs(pops), CheckType.ACCURACY)

    def _ipe_rulesets(self, pops: CM03Populations) -> IPECheckResult:
        diffs = []
        for repo, src in pops.settings.items():
            fetched = {int(r["id"]) for r in src.value.rulesets if "id" in r}
            for rule in src.value.effective_rules:
                rid = rule.get("ruleset_id")
                if isinstance(rid, int) and rid not in fetched:
                    diffs.append(Difference(
                        repo, "Active rule from a ruleset not retrieved",
                        f"{rule.get('type')} rule from ruleset {rid} "
                        f"({rule.get('ruleset_source_type', '?')})"))
        return self._result(2, "Rulesets applying to production branches",
                            "GET /rules/branches/{branch} ruleset_id",
                            "GET /rulesets and /rulesets/{id}", len(pops.settings), diffs,
                            self._refs(pops), CheckType.COMPLETENESS)

    def _ipe_changes(self, pops: CM03Populations) -> IPECheckResult:
        log = pops.audit.value
        diffs = []
        if not log.covers_query:
            diffs.append(Difference("Audit log coverage", "Audit log does not cover the period",
                                    f"history from {log.coverage_start:%Y-%m-%d}; period starts "
                                    f"{log.query_start:%Y-%m-%d}"))
        for repo in pops.settings:
            for e in pops.repo_events(repo):
                if e.event_name != OVERRIDE:
                    diffs.append(Difference(repo, "Protection changed during the period",
                                            f"{e.event_name} by {e.actor} at {_fmt(e.event_time)}"))
        ev = pops.audit.evidence.evidence_id
        return self._result(3, "Branch protection over the period",
                            "Settings at extraction", f"Organization audit log ({ev})",
                            len(pops.settings), diffs, [*self._refs(pops), ev],
                            CheckType.COMPLETENESS)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: CM03Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=f"{repo}:{pops.gh.production_branch}",
                           label=f"{repo} {pops.gh.production_branch}",
                           fields={"Repository": repo,
                                   "Protected by": "; ".join(pops.protection(repo).sources)
                                   or "(not protected)"})
                for repo in sorted(pops.settings)]

    def population_tables(self, pops: CM03Populations, ctx: RunContext) -> list[Table]:
        rows: list[list[object]] = []
        for repo in sorted(pops.settings):
            p = pops.protection(repo)
            rows.append([repo, "; ".join(p.sources) or "(not protected)", p.approvals,
                         "Yes" if p.stale_dismissed else "No",
                         "N/A" if p.admins_enforced is None else
                         ("Yes" if p.admins_enforced else "No"),
                         "; ".join(p.bypass) or "(none)",
                         "Yes" if p.force_push_blocked else "No",
                         "Yes" if p.deletion_blocked else "No",
                         ", ".join(p.status_checks) or "(none)"])
        events = [[_fmt(e.event_time), ", ".join(e.targets(GH_REPO)), e.event_name, e.actor]
                  for repo in sorted(pops.settings) for e in pops.repo_events(repo)]
        return [
            Table(title=f"Effective protection of {pops.gh.production_branch} "
                        "(classic protection and active rulesets combined)",
                  columns=["Repository", "Protected by", "Required approvals",
                           "Stale approvals dismissed", "Enforced for admins", "Bypass actors",
                           "Force push blocked", "Deletion blocked", "Required checks"],
                  rows=rows, evidence_ids=self._refs(pops),
                  note=(f"Required: {pops.gh.required_approvals} approval(s)"
                        + ("; stale approvals dismissed" if pops.gh.require_stale_review_dismissal
                           else "") + ".")),
            Table(title="Branch protection events in the period (organization audit log)",
                  columns=["Time", "Repository", "Event", "Actor"], rows=events,
                  evidence_ids=[pops.audit.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: CM03Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        repo = occurrence.fields["Repository"]
        p = pops.protection(repo)
        refs = (pops.settings[repo].evidence.evidence_id,)
        out: list[AttributeResult] = []
        if not p.protected:
            for a in attributes:
                out.append(AttributeResult(a, Result.EXCEPTION, f"{pops.gh.production_branch} "
                                           "has no branch protection and no active ruleset.",
                                           evidence_refs=refs))
            return out
        for a in attributes:
            if a == "A":
                out.append(self._reviews(p, pops, refs))
            elif a == "B":
                out.append(self._bypass(p, pops, repo, refs))
            elif a == "C":
                gaps = [x for x, ok in (("force pushes allowed", p.force_push_blocked),
                                        ("branch deletion allowed", p.deletion_blocked)) if not ok]
                out.append(AttributeResult(
                    "C", Result.EXCEPTION if gaps else Result.PASS,
                    _sentence(gaps) if gaps
                    else "Force pushes and branch deletion are blocked.", evidence_refs=refs))
            elif a == "D":
                out.append(AttributeResult(
                    "D", Result.PASS if p.status_checks else Result.EXCEPTION,
                    f"Required checks: {', '.join(p.status_checks)}." if p.status_checks
                    else "No required status checks.", evidence_refs=refs))
        return out

    def _reviews(self, p: Protection, pops: CM03Populations,
                 refs: tuple[str, ...]) -> AttributeResult:
        need = pops.gh.required_approvals
        gaps = []
        if p.approvals < need:
            gaps.append(f"{p.approvals} approving review(s) required; policy requires {need}")
        if pops.gh.require_stale_review_dismissal and not p.stale_dismissed:
            gaps.append("approvals are not dismissed when new commits are pushed, and the last "
                        "push need not be approved, so code can change after approval")
        if gaps:
            return AttributeResult("A", Result.EXCEPTION, _sentence(gaps),
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS, f"{p.approvals} approving review(s) required; "
                               "stale approvals dismissed.", evidence_refs=refs)

    def _bypass(self, p: Protection, pops: CM03Populations, repo: str,
                refs: tuple[str, ...]) -> AttributeResult:
        gaps = []
        if p.admins_enforced is False:
            gaps.append("classic protection is not enforced for administrators")
        if p.bypass:
            gaps.append("bypass allowed for " + "; ".join(p.bypass))
        used = [e for e in pops.repo_events(repo) if e.event_name == OVERRIDE]
        if used:
            gaps.append("protection was overridden " + "; ".join(
                f"by {e.actor} at {_fmt(e.event_time)}" for e in used))
        ev_refs = (*refs, pops.audit.evidence.evidence_id)
        if gaps:
            return AttributeResult("B", Result.EXCEPTION, _sentence(gaps),
                                   evidence_refs=ev_refs)
        return AttributeResult("B", Result.PASS, "Enforced for everyone, no bypass actors and no "
                               "override in the period.", evidence_refs=ev_refs)
