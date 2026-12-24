//! Colours, fonts and text layout of the design: Inter in three weights, every text in upper case.

use std::sync::Arc;

use eframe::egui::epaint::text::{FontData, FontDefinitions, LayoutJob, TextFormat, TextWrapping};
use eframe::egui::{Color32, Context, FontFamily, FontId, Galley, Painter, Pos2, Stroke, Theme};

use super::sizes;

pub const WHITE: Color32 = Color32::WHITE;
pub const BLACK: Color32 = Color32::BLACK;
pub const INK: Color32 = Color32::from_rgb(0x33, 0x33, 0x33);
pub const MUTED: Color32 = Color32::from_rgb(0x55, 0x55, 0x55);
pub const RED: Color32 = Color32::from_rgb(0xD4, 0x00, 0x00);
const SELECTION: Color32 = Color32::from_rgb(0xCC, 0xCC, 0xCC);

/// Whether something is ordinary or destroys something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Danger,
}

impl Tone {
    pub fn color(self) -> Color32 {
        match self {
            Self::Normal => BLACK,
            Self::Danger => RED,
        }
    }
}

const REGULAR: &str = "regular";
const SEMIBOLD: &str = "semibold";
const EXTRABOLD: &str = "extrabold";

/// A font family, size and line height, in points.
#[derive(Clone, Copy)]
pub struct TextStyle {
    family: &'static str,
    size: f32,
    line_height: f32,
}

const fn style(family: &'static str, size: f32, line_height: f32) -> TextStyle {
    TextStyle {
        family,
        size,
        line_height,
    }
}

pub const HEADLINE: TextStyle = style(EXTRABOLD, 30.0, 32.0);
pub const STATUS: TextStyle = style(SEMIBOLD, 12.0, 16.0);
pub const EMPTY: TextStyle = style(SEMIBOLD, 14.0, 21.0);
pub const TILE_TITLE: TextStyle = style(EXTRABOLD, 16.0, 20.0);
pub const TILE_LINE: TextStyle = style(SEMIBOLD, 11.0, 15.0);
pub const BUTTON: TextStyle = style(SEMIBOLD, 12.0, 16.0);
pub const DIALOG_TITLE: TextStyle = style(EXTRABOLD, 26.0, 30.0);
pub const DIALOG_BODY: TextStyle = style(SEMIBOLD, 12.0, 18.0);
pub const LABEL: TextStyle = style(EXTRABOLD, 10.0, 12.0);
pub const INPUT: TextStyle = style(SEMIBOLD, 14.0, 18.0);
pub const ERROR: TextStyle = style(EXTRABOLD, 12.0, 16.0);
pub const DISPLAY: TextStyle = style(EXTRABOLD, 56.0, 60.0);
pub const LEAD: TextStyle = style(REGULAR, 15.0, 22.0);
pub const ROW: TextStyle = style(REGULAR, 12.0, 15.0);
pub const SUBTITLE: TextStyle = style(EXTRABOLD, 18.0, 22.0);

impl TextStyle {
    pub fn font(self) -> FontId {
        FontId::new(self.size, FontFamily::Name(self.family.into()))
    }

    /// Lays `text` out in upper case, wrapped at `width`.
    pub fn layout(self, painter: &Painter, text: &str, color: Color32, width: f32) -> Arc<Galley> {
        let format = TextFormat {
            line_height: Some(self.line_height),
            ..TextFormat::simple(self.font(), color)
        };
        let mut job = LayoutJob::single_section(text.to_uppercase(), format);
        job.wrap.max_width = width;
        painter.layout_job(job)
    }

    /// Lays `text` out in upper case on one line, cut with an ellipsis at `width`.
    pub fn layout_line(
        self,
        painter: &Painter,
        text: &str,
        color: Color32,
        width: f32,
    ) -> Arc<Galley> {
        let format = TextFormat::simple(self.font(), color);
        let mut job = LayoutJob::single_section(text.to_uppercase(), format);
        job.wrap = TextWrapping::truncate_at_width(width);
        painter.layout_job(job)
    }

    /// Paints `text` from `top_left` and returns the y coordinate below it.
    pub fn paint(
        self,
        painter: &Painter,
        top_left: Pos2,
        text: &str,
        color: Color32,
        width: f32,
    ) -> f32 {
        let galley = self.layout(painter, text, color, width);
        let bottom = top_left.y + galley.size().y;
        painter.galley(top_left, galley, color);
        bottom
    }
}

pub fn ink_line() -> Stroke {
    Stroke::new(sizes::LINE, INK)
}

/// Sets fonts and colours. Call it once, before the first frame.
pub fn install(ctx: &Context) {
    ctx.set_fonts(fonts());
    ctx.set_theme(Theme::Light);
    ctx.global_style_mut(|style| {
        style.visuals.selection.bg_fill = SELECTION;
        style.visuals.text_cursor.stroke = Stroke::new(sizes::LINE, BLACK);
    });
    // The window has a fixed size, so zoomed content would not fit.
    ctx.options_mut(|options| options.zoom_with_keyboard = false);
}

fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::empty();
    let faces: [(&str, &'static [u8], &[FontFamily]); 3] = [
        (
            "inter-regular",
            include_bytes!("../../assets/fonts/Inter-Regular.ttf"),
            &[
                FontFamily::Proportional,
                FontFamily::Monospace,
                FontFamily::Name(REGULAR.into()),
            ],
        ),
        (
            "inter-semibold",
            include_bytes!("../../assets/fonts/Inter-SemiBold.ttf"),
            &[FontFamily::Name(SEMIBOLD.into())],
        ),
        (
            "inter-extrabold",
            include_bytes!("../../assets/fonts/Inter-ExtraBold.ttf"),
            &[FontFamily::Name(EXTRABOLD.into())],
        ),
    ];
    for (name, bytes, families) in faces {
        fonts
            .font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
        for family in families {
            fonts.families.insert(family.clone(), vec![name.to_owned()]);
        }
    }
    fonts
}
