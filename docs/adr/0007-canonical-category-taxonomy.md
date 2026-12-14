# ADR 0007: `TargetKind` Is the Canonical Taxonomy; Presets Are Frontend Compositions

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

RFC-002 (`docs/COMMUNITY_DISCUSSIONS.md`) identified three divergent
user-facing groupings of the same rules:

- CLI `--category` filtering by `TargetKind` (`cache`, `temp`, `log`,
  `build_artifact`, ...).
- GUI *Custom Clean* grouping into `Junk` / `Browser` / `Advisories` via
  `CatalogDomain` (`sweeprs-rules` catalog).
- GUI *Health Check* bucketing candidates into four summary cards.

An earlier Health Check implementation bucketed by `rule_id` string prefixes
(`browsers.*`, `dev.*`, `editors.*`) — silently wrong for rule IDs such as
`common.browser.*` — and was replaced by bucketing on `TargetKind`
(`BrowserCache` -> Privacy & Browsers, `PackageCache`/`BuildArtifact` -> Dev
& Toolchains, `MaintenanceAdvisory` -> System Advisories, else Space & Junk).
The open question was whether a new canonical field (e.g. `ScanPreset` in the
rule schema or core) is needed to unify presentation.

## Decision

1. **`TargetKind` stays the single canonical technical taxonomy** in
   `sweeprs-core`. It is the value policy, risk, and `advisory_only` semantics
   already depend on; no second taxonomy field is added to `RuleDefinition`
   or `schemas/rule.schema.json`.
2. **User-facing groupings are frontend compositions over `TargetKind`** (and
   the rules catalog's `CatalogDomain` where a catalog view is shown):
   - *Health Check* = a `Safe`-risk scan whose results are bucketed by
     `TargetKind` into four cards.
   - *Custom Clean* = selected rule IDs with `Junk`/`Browser`/`Advisories`
     presentation groups derived from catalog/target-kind data.
   - CLI `--category` filters by `TargetKind` directly.
   No composition may key off `rule_id` string prefixes.
3. **Presets live where they are consumed** (e.g. GUI scan requests in
   `sweeprs-gui-core`), not in core. A preset is a request shape
   (`max_risk_tier`, rule/category selection), not a new domain concept.

## Consequences

- **Positive:** one taxonomy to keep consistent; rule authors learn a single
  field (`target_kind`); frontends can re-present without schema churn or
  core changes, and cannot drift into prefix heuristics.
- **Trade-off:** a future rule whose user-facing group is genuinely
  orthogonal to its `TargetKind` (e.g. a cache that must present as
  "privacy" for markup reasons) cannot express that without either a
  `TargetKind` split or a new field — revisit then with evidence.
- **Revisit criteria:** a new ADR may add presentation metadata to the rule
  schema only if at least two frontends need the same orthogonal grouping
  and `TargetKind` cannot express it without harming policy semantics.

## Verification

- Health Check bucketing uses `candidate.target_kind` exclusively
  (`apps/sweeprs-gui/src/views/health_check.rs`).
- `sweeprs-cli` `--category` and `sweeprs-rules` catalog grouping remain
  consistent with `TargetKind`/`CatalogDomain`; workspace tests pass on
  Linux and Windows, and CI `rules-and-docs-check` validates packs against
  the schema.
