//! Design tokens for the desktop GUI (ADR 0008).
//!
//! Single source for control heights and spacing so every row of
//! controls aligns by construction instead of by per-view literals.
//! Views consume these constants; they do not invent sizes.

/// Standard interactive control height (buttons, inputs, selects,
/// number inputs, stepper groups). Widgets sharing a row share this.
/// Note: cpui widget builders expose no `.h()`; the default button and
/// number-input heights already come from `Theme::control_height`
/// (32.0), so alignment is achieved by *not* downgrading any control in
/// a row to its `.small()` variant (24.0), not by sizing widgets here.
pub const CONTROL_H: f32 = 32.0;

/// Dense toolbar control height. Only for genuinely compact toolbars,
/// and then uniformly — never mixed with [`CONTROL_H`] in one row.
pub const CONTROL_H_SM: f32 = 28.0;

/// Sidebar navigation row height, identical expanded and collapsed.
pub const NAV_ROW_H: f32 = 36.0;

/// Collapsed sidebar rail width.
pub const RAIL_W: f32 = 56.0;

/// Expanded sidebar width.
pub const SIDEBAR_W: f32 = 232.0;

/// Standard data-table row height.
pub const TABLE_ROW_H: f32 = 36.0;

/// Data-table header row height.
pub const TABLE_HEADER_H: f32 = 32.0;

/// Status/count badge height. Badges are for varying, actionable
/// values only — constant text belongs in a plain column.
pub const BADGE_H: f32 = 20.0;

/// 4px-based spacing ramp (Fluent 2 global spacing ramp values).
pub const SPACE_2: f32 = 2.0;
pub const SPACE_XS: f32 = 4.0;
pub const SPACE_6: f32 = 6.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_10: f32 = 10.0;
pub const SPACE_MD: f32 = 12.0;
pub const SPACE_LG: f32 = 16.0;
pub const SPACE_XL: f32 = 20.0;
pub const SPACE_2XL: f32 = 24.0;
pub const SPACE_3XL: f32 = 32.0;

/// Standard horizontal page padding.
pub const PAGE_PAD_X: f32 = 20.0;

/// Corner radius for interactive controls.
pub const RADIUS_CONTROL: f32 = 6.0;

/// Corner radius for cards.
pub const RADIUS_CARD: f32 = 8.0;
