//! Measures shared by components and screens, in points, named for their role.

use eframe::egui::{Vec2, vec2};

/// Outlines of controls and lines between rows.
pub const LINE: f32 = 1.0;
/// The outline of a hovered or focused control.
pub const STRONG_LINE: f32 = 2.0;
/// The border of what lies on top of a screen: dialogs and menus.
pub const RAISED_BORDER: f32 = 4.0;

/// From the edge of a screen or dialog to its content.
pub const EDGE_MARGIN: f32 = 20.0;
/// Between controls that stand side by side.
pub const CONTROL_GAP: f32 = 12.0;
/// Above and below the main buttons at the bottom of a screen or dialog.
pub const ACTION_MARGIN: f32 = 14.0;
/// From the title bar to the page title of a screen.
pub const PAGE_TOP: f32 = 18.0;
/// Between a label and its field.
pub const LABEL_GAP: f32 = 6.0;
/// Between one field and the next.
pub const FIELD_GAP: f32 = 14.0;
/// Between the parts of one field.
pub const PART_GAP: f32 = 8.0;
/// Between a field's outline and its text.
pub const FIELD_PADDING: f32 = 10.0;

pub const TITLE_BAR_HEIGHT: f32 = 40.0;
/// The main buttons of a screen or dialog.
pub const ACTION_HEIGHT: f32 = 44.0;
pub const FIELD_HEIGHT: f32 = 36.0;
pub const INFO_ROW_HEIGHT: f32 = 40.0;
pub const SWITCH_HEIGHT: f32 = 34.0;
pub const OPTION_HEIGHT: f32 = 32.0;
/// Between the cells of an option grid.
pub const OPTION_GAP: f32 = 4.0;
pub const MENU_ITEM_HEIGHT: f32 = 48.0;
pub const MENU_WIDTH: f32 = 164.0;
pub const ICON_BUTTON: Vec2 = vec2(34.0, 36.0);
