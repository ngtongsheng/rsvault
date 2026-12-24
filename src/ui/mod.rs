//! Reusable egui components: square, flat, black and white with red for what matters.
//!
//! [`theme`] holds colours and text styles, [`sizes`] holds measures. Call [`theme::install`] once before the first
//! frame. Components know nothing about the app that uses them, and all follow one interface:
//!
//! - **Shape**: a builder that implements [`Widget`](eframe::egui::Widget). The constructor takes what the component
//!   cannot do without, methods take the rest: `ui.add(Button::red("Delete"))`. A component that offers a choice, such
//!   as [`Menu`], has a `show` method instead.
//! - **Size**: a component picks its own height, and fills the available width unless it has a fixed one. To decide the
//!   size yourself, use `ui.place(rect, component)`: the component then fills exactly `rect`.
//! - **Result**: widgets return egui's [`Response`](eframe::egui::Response). `show` methods return what was chosen, as
//!   the caller's own value. No component changes anything outside itself.
//! - **State**: hover and keyboard focus come from egui. Disable with `ui.add_enabled(false, component)`; there is no
//!   flag for it on the component. Disabled controls are drawn faded.
//! - **Name**: every control has a label, and screen readers get it as typed. Where the label is not visible, as on an
//!   [`IconButton`], the constructor still asks for it.
//! - **Id**: made from the label and the `Ui`'s scope, so focus survives layout changes. Two controls with the same
//!   label in one scope need a `ui.push_id` around one of them.

mod button;
mod icon;
mod icon_button;
mod interaction;
mod menu;
pub mod sizes;
pub mod theme;

pub use button::Button;
pub use icon::Icon;
pub use icon_button::IconButton;
pub use interaction::{click_area, focus_ring};
pub use menu::{Menu, MenuEvent};
