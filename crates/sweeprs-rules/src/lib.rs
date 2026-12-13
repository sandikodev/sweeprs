//! Declarative TOML rule pack loader, static safety validator, and [`sweeprs_core::RuleProvider`]
//! implementation for `sweeprs`.

pub mod catalog;
pub mod loader;
pub mod validator;

pub use catalog::{
    build_catalog, render_catalog_markdown, CatalogDomain, CatalogMode, CatalogRuleEntry,
    CatalogSection, RuleCatalog,
};
pub use loader::{
    default_system_policy_paths, embedded_default_packs, load_policy_override_file, PackMetadata,
    RulePack, RulesError, TomlRuleProvider, EMBEDDED_RULE_PACK_SOURCES,
};
pub use validator::{RuleValidator, ValidationIssue, ValidationSeverity};
