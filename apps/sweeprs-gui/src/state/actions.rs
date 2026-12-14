//! SweeprsApp action methods: scan/apply/quarantine operations started from views.

use super::*;

impl SweeprsApp {
    /// Triggers a Health Check safe scan in the background worker.
    pub fn start_health_check_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some("Scanning system health & safe hygiene candidates...".to_string());
        self.progress_fraction = 0.08;
        self.scan_cancel_requested = false;
        self.last_report = None;
        self.active_tab = GuiTab::HealthCheck;
        worker.send(WorkerCommand::Scan {
            origin: ScanOrigin::HealthCheck,
            rule_ids: Vec::new(),
            max_risk_tier: RiskTier::Safe,
            include_hidden: self.include_hidden,
            exclude_globs: self.prefs.exclude_globs.clone(),
            min_age_hours_floor: Some(self.prefs.min_age_hours_temp),
        });
    }

    /// Triggers a Custom Clean dry-run scan over checked rules.
    pub fn start_custom_clean_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        // Fail closed: the engine treats an empty rule list as "all rules"
        // (engine.rs scan filter), so an empty selection must never scan.
        if self.selected_rule_ids.is_empty() {
            self.banner = Some((
                BannerTone::Warning,
                "Select at least one category to check.".to_string(),
            ));
            return;
        }
        let rule_ids: Vec<String> = self.selected_rule_ids.iter().cloned().collect();
        self.busy_label = Some("Analyzing checked Custom Clean rules (Dry-Run)...".to_string());
        self.progress_fraction = 0.08;
        self.scan_cancel_requested = false;
        self.last_report = None;
        self.active_tab = GuiTab::CustomClean;
        worker.send(WorkerCommand::DetectRunningBrowsers);
        worker.send(WorkerCommand::Scan {
            origin: ScanOrigin::CustomClean,
            rule_ids,
            max_risk_tier: self.risk_ceiling,
            include_hidden: self.include_hidden,
            exclude_globs: self.prefs.exclude_globs.clone(),
            min_age_hours_floor: Some(self.prefs.min_age_hours_temp),
        });
    }

    /// Executes Quarantine or PermanentDelete for the active Health Check plan.
    pub fn execute_health_plan(&mut self, mode: ExecutionMode) {
        let plan = self.health_plan.clone();
        self.execute_plan(plan, mode);
    }

    /// Executes Quarantine or PermanentDelete for the active Custom Clean plan.
    pub fn execute_custom_plan(&mut self, mode: ExecutionMode) {
        // Fail closed at the mutation edge: apply always executes the full
        // stored plan, so a selection that hides part of that plan (rules
        // unchecked after scanning) must never reach the worker.
        if self.custom_plan_has_hidden_reclaimable() {
            self.banner = Some((
                BannerTone::Warning,
                "Selection changed since the last check; check again before cleaning.".to_string(),
            ));
            return;
        }
        let plan = self.custom_plan.clone();
        self.execute_plan(plan, mode);
    }

    /// True when the stored Custom Clean plan holds reclaimable candidates
    /// the current rule selection no longer displays (rules unchecked after
    /// the scan). Single predicate shared by the footer disable state and
    /// the `execute_custom_plan` guard so display and execution cannot drift.
    #[must_use]
    pub fn custom_plan_has_hidden_reclaimable(&self) -> bool {
        let Some(plan) = &self.custom_plan else {
            return false;
        };
        plan.candidates.iter().any(|candidate| {
            !candidate.advisory_only && !self.selected_rule_ids.contains(&candidate.rule_id)
        })
    }

    fn execute_plan(&mut self, plan: Option<ExecutionPlan>, mode: ExecutionMode) {
        let (Some(worker), Some(plan)) = (&self.worker, plan) else {
            return;
        };
        let label = match mode {
            ExecutionMode::Quarantine => "Moving selected candidates to reversible Quarantine...",
            ExecutionMode::PermanentDelete => "Executing permanent deletion...",
            ExecutionMode::AnalyzeOnly => "Dry-run...",
        };
        self.busy_label = Some(label.to_string());
        self.progress_fraction = 0.15;
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::Apply {
            plan: Box::new(plan),
            mode,
        });
    }

    /// Triggers boundary-safe Disk Analyzer in background.
    pub fn start_disk_analyze(&mut self) {
        let Some(worker) = &self.worker else { return };
        let root = if self.analyze_root.trim().is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(self.analyze_root.trim())
        };
        self.busy_label = Some(format!(
            "Analyzing disk footprint under {}...",
            root.display()
        ));
        self.progress_fraction = 0.25;
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::Analyze(AnalyzeRequest {
            root,
            max_depth: self.analyze_depth as usize,
            top_n: 50,
            min_bytes: u64::from(self.analyze_min_mb).saturating_mul(1_048_576),
            include_hidden: self.analyze_hidden,
        }));
    }

    /// Triggers Duplicate Finder scan in background.
    pub fn start_duplicate_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        let root = if self.dup_root_input.trim().is_empty() {
            self.bootstrap
                .as_ref()
                .map(|b| b.profile.home_dir.clone())
                .unwrap_or_else(|| PathBuf::from("."))
        } else {
            PathBuf::from(self.dup_root_input.trim())
        };
        self.busy_label = Some(format!("Scanning duplicates under {}...", root.display()));
        self.progress_fraction = 0.2;
        self.scan_cancel_requested = false;
        self.dup_selected_paths.clear();
        worker.send(WorkerCommand::DuplicateScan(DuplicateScanRequest {
            roots: vec![root],
            match_by_name: self.dup_match_name,
            match_by_size: self.dup_match_size,
            match_by_content: self.dup_match_content,
            ignore_zero_byte: self.dup_ignore_zero,
            ignore_hidden: self.dup_ignore_hidden,
            min_bytes: if self.dup_ignore_zero { 1 } else { 0 },
            max_depth: 12,
        }));
    }

    /// Quarantines all checked duplicate files via `WorkerCommand::QuarantineFiles`.
    pub fn quarantine_selected_duplicates(&mut self) {
        let Some(worker) = &self.worker else { return };
        if self.dup_selected_paths.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = self.dup_selected_paths.iter().cloned().collect();
        self.busy_label = Some(format!("Quarantining {} duplicate file(s)...", paths.len()));
        self.progress_fraction = 0.3;
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::QuarantineFiles(paths));
    }

    pub fn request_target_switch(&mut self, spec: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Switching target to '{spec}'..."));
        self.progress_fraction = 0.3;
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::SwitchTarget(spec.to_string()));
    }

    pub fn request_restore_quarantine(&mut self, entry_id: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Restoring '{entry_id}'..."));
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::QuarantineRestore {
            entry_id: entry_id.to_string(),
            overwrite: self.quarantine_overwrite,
        });
    }

    pub fn request_purge_quarantine(&mut self, entry_id: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Purging '{entry_id}'..."));
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::QuarantinePurge(entry_id.to_string()));
    }

    pub fn request_prune_quarantine(&mut self) {
        let Some(worker) = &self.worker else { return };
        let days = u64::from(self.quarantine_prune_days);
        self.busy_label = Some(format!("Pruning entries older than {days} day(s)..."));
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::QuarantinePrune(days));
    }

    pub fn request_inspect_system(&mut self) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some("Inspecting startup items & installed packages...".to_string());
        self.progress_fraction = 0.25;
        self.scan_cancel_requested = false;
        worker.send(WorkerCommand::InspectSystem);
    }

    pub fn select_default_safe_rules(&mut self) {
        let Some(boot) = &self.bootstrap else { return };
        self.selected_rule_ids.clear();
        for section in &boot.app_catalog.sections {
            for rule in &section.rules {
                if (!self.prefs.compatible_rules_only || rule_matches_profile(rule, &boot.profile))
                    && rule.risk_tier == RiskTier::Safe
                    && rule.mode == sweeprs_rules::CatalogMode::Quarantine
                {
                    self.selected_rule_ids.insert(rule.id.clone());
                }
            }
        }
    }

    /// Computes Custom Clean results matching currently checked rules by
    /// filtering the existing plan; no sizes exist before the first scan.
    #[must_use]
    pub fn custom_clean_summaries(&self) -> (Vec<CustomCleanGroupSummary>, u64, u64) {
        let Some(plan) = &self.custom_plan else {
            return (Vec::new(), 0, 0);
        };

        let mut buckets: BTreeMap<String, CustomCleanGroupSummary> = BTreeMap::new();
        for cand in &plan.candidates {
            if !self.selected_rule_ids.contains(&cand.rule_id) {
                continue;
            }
            let group_name = rule_group_title(&cand.rule_id, cand.target_kind);
            let entry =
                buckets
                    .entry(group_name.clone())
                    .or_insert_with(|| CustomCleanGroupSummary {
                        group_name,
                        item_count: 0,
                        total_bytes: 0,
                        rule_ids: Vec::new(),
                        candidates: Vec::new(),
                    });
            entry.item_count = entry.item_count.saturating_add(cand.file_count);
            entry.total_bytes = entry.total_bytes.saturating_add(cand.estimated_bytes);
            if !entry.rule_ids.contains(&cand.rule_id) {
                entry.rule_ids.push(cand.rule_id.clone());
            }
            entry.candidates.push(cand.clone());
        }

        let mut list: Vec<_> = buckets.into_values().collect();
        match self.custom_sort {
            Some(sort) => list.sort_by(|a, b| match sort.column {
                0 => sort.order(a.group_name.cmp(&b.group_name)),
                1 => sort.order(a.item_count.cmp(&b.item_count)),
                _ => sort.order(a.total_bytes.cmp(&b.total_bytes)),
            }),
            None => list.sort_by(|a, b| {
                b.total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| a.group_name.cmp(&b.group_name))
            }),
        }

        let total_bytes = list
            .iter()
            .map(|g| g.total_bytes)
            .fold(0u64, u64::saturating_add);
        let total_items = list
            .iter()
            .map(|g| g.item_count)
            .fold(0u64, u64::saturating_add);
        (list, total_bytes, total_items)
    }
}
