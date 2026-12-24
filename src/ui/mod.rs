//! Reusable egui components: square, flat, black and white with red for what matters.
//!
//! [`theme`] holds colours and text styles, [`sizes`] holds measures. Call [`theme::install`] once before the first
//! frame. Components know nothing about the app that uses them, and all follow one interface:
//!
//! - **Shape**: a builder that implements [`Widget`](eframe::egui::Widget). The constructor takes what the component
//!   cannot do without, methods take the rest: `ui.add(Button::red("Delete"))`. A component that offers a choice, such
//!   as [`Menu`], [`Segmented`] or [`OptionGrid`], has a `show` method instead, and so do [`Dialog`] and
//!   [`TitleBar`], which hold other things.
//! - **Size**: a component picks its own height, and fills the available width unless it has a fixed one. To decide the
//!   size yourself, use `ui.place(rect, component)`: the component then fills exactly `rect`.
//! - **Result**: widgets return egui's [`Response`](eframe::egui::Response). `show` methods return what was chosen, as
//!   the caller's own value. No component changes anything outside itself.
//! - **State**: hover and keyboard focus come from egui. Disable with `ui.add_enabled(false, component)`; there is no
//!   flag for it on the component. Disabled controls are drawn faded.
//! - **Name**: every control has a label, and screen readers get it as typed. Where the label is not visible, as on an
//!   [`IconButton`], the constructor still asks for it.
//! - **Fields**: [`TextField`], [`PasswordField`] and [`NumberField`] draw their label above the input and edit a value
//!   the caller keeps. egui remembers their cursor and undo history by id: give one with `id` to drop that later with
//!   [`forget_input`]. [`PathField`] is a button that looks like an input.
//! - **Id**: made from the label and the `Ui`'s scope, so focus survives layout changes. Two controls with the same
//!   label in one scope need a `ui.push_id` around one of them.

mod alert;
mod button;
mod caption;
mod choice;
mod dialog;
mod error_text;
mod field;
mod icon;
mod icon_button;
mod info_row;
mod interaction;
mod menu;
mod number_field;
mod option_grid;
mod page_title;
mod password;
mod password_field;
mod path_field;
mod segmented;
pub mod sizes;
mod step_bar;
mod text_field;
pub mod theme;
mod title_bar;

pub use alert::Alert;
pub use button::Button;
pub use caption::Caption;
pub use dialog::{Dialog, DialogEvent};
pub use error_text::ErrorText;
pub use field::forget_input;
pub use icon::Icon;
pub use icon_button::IconButton;
pub use info_row::InfoRow;
pub use interaction::{click_area, focus_ring};
pub use menu::{Menu, MenuEvent};
pub use number_field::NumberField;
pub use option_grid::OptionGrid;
pub use page_title::PageTitle;
pub use password::Password;
pub use password_field::PasswordField;
pub use path_field::PathField;
pub use segmented::Segmented;
pub use step_bar::StepBar;
pub use text_field::TextField;
pub use title_bar::{TitleBar, TitleBarEvent};
