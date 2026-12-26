# Components of the vault window

`vvault::ui` holds square, flat egui components. See all of them, in every state, with `cargo run --example gallery`.
Call `theme::install(ctx)` before the first frame. The interface they share is in the module docs, `src/ui/mod.rs`.

## Red and black
- **Red**: something is on, the main action of a dialog, a warning or an error. Nothing else is red.
- **Black fill**: the selected option, a done step, or the main button of a screen without a dialog.
- Text is drawn in upper case; stored values keep their case. Dialogs and menus have a thick black border.

## Tokens
Colours and text styles are in `ui::theme` (`Tone::Normal` is black, `Tone::Danger` red), measures in `ui::sizes`, named
for their role. Use them instead of numbers and colours of your own.

![Colours, text styles and measures](images/gallery-tokens.png)

## Actions
![Buttons, icon buttons, menu](images/gallery-actions.png)

| Component | What it is for, and when to use it |
|---|---|
| `Button` | A text action. `red`: a dialog's main one. `black`: a screen's main one. `outlined`: everything else. |
| `IconButton` | An action shown as an `Icon`, where the meaning is obvious. The label is for screen readers. |
| `Icon` | A small painted picture: info, minimize, close, more, folder. |
| `Menu` | A raised list of actions on one thing. Open for as long as you call `show`. |
| `click_area`, `focus_ring` | For a clickable control of your own: role, screen reader name and focus outline. |

```rust
if ui.add(Button::red("Delete")).clicked() { delete(); }
ui.add_enabled(ready, Button::outlined("Cancel"));
if ui.add(IconButton::new(Icon::Close, "Close").tone(Tone::Danger)).clicked() { close(); }
ui.add(IconButton::new(Icon::More, "More").tint(theme::WHITE));
Icon::Folder.paint(ui.painter(), center, theme::BLACK);
let side = Icon::SIZE;
let menu = Menu::new(Id::unique("menu")).item(1, "Open", Tone::Normal).item(2, "Delete", Tone::Danger);
let picked: Option<MenuEvent<u8>> = menu.show(ui.ctx(), right_top);
let response = click_area(ui, rect, ui.scope_id().with("tile"), Role::Button, "Open the tile");
focus_ring(ui.painter(), rect, &response, theme::RED);
```

## Inputs
![Typed fields and the path field, live and disabled](images/gallery-inputs.png)

| Component | What it is for, and when to use it |
|---|---|
| `TextField` | One line of text under its label. |
| `PasswordField`, `Password` | A secret. Only bullets reach egui; `take` hands over a buffer that is wiped on drop. |
| `NumberField` | Digits only, typed or pasted. You parse the text and apply limits. |
| `PathField` | Shows a location; a click asks you to open a picker. |
| `forget_input` | Drops a field's cursor and undo history, when its dialog closes. |

```rust
ui.add(TextField::new("Name", &mut name));
ui.add(TextField::new("Title", &mut title).id(Id::unique("title")));
ui.add(PasswordField::new("Password", &mut password).id(Id::unique("password")));
let secret = password.take();
ui.add(NumberField::new("Size", &mut digits));
let size: Option<u64> = digits.parse().ok();
if ui.add(PathField::new("Choose folder", &folder)).clicked() { pick_folder(); }
let shortened = ui.add(PathField::new("Choose file", Path::new("notes/today.txt")));
forget_input(ui.ctx(), Id::unique("title"));
forget_input(ui.ctx(), Id::unique("password"));
```

## Choices
![Switches and option grids, live and disabled](images/gallery-choices.png)

| Component | What it is for, and when to use it |
|---|---|
| `Segmented` | Two or three options side by side, one always selected. Short labels. |
| `OptionGrid` | Many very short options, such as letters or days, all visible. None may be selected. |

```rust
let view = Segmented::new("View", current).option(0, "List").option(1, "Grid");
if let Some(picked) = view.show(ui) { current = picked; }
let days = OptionGrid::new("Day", 7, day).option('m', "Mon").option('t', "Tue");
day = days.show(ui).or(day);
```

## Feedback
![Alerts, error texts, captions and step bars](images/gallery-feedback.png)

| Component | What it is for, and when to use it |
|---|---|
| `Alert` | A standing warning about what the action will do. |
| `ErrorText` | Why something was just refused or failed. |
| `Caption` | The heading of a control that draws none, such as a switch. |
| `StepBar` | Where the user is in a short sequence of steps. |

```rust
ui.add(Alert::new("This cannot be undone."));
ui.add(Alert::new(warning));
ui.add(ErrorText::new("The name is already taken."));
if let Some(reason) = &error { ui.add(ErrorText::new(reason)); }
ui.add(Caption::new("View"));
ui.add_space(sizes::LABEL_GAP);
ui.add(StepBar::new(2, 3));
ui.add(StepBar::new(step, STEPS));
```

## Layout
![Title bar and dialog, page titles, info rows](images/gallery-layout.png)

| Component | What it is for, and when to use it |
|---|---|
| `TitleBar` | The top of a window without an OS frame, buttons on the right or, with `leading`, on the left. You act on a drag or a button. |
| `Dialog` | One task over the screen: title, scrolling body, optional strip, two buttons. Enter and Escape included. |
| `PageTitle` | A screen's headline, with a status line; `large` for a screen about one name. |
| `InfoRow` | A fact as label and value. Stack rows without a gap; keep values short. |

```rust
let bar = TitleBar::new().leading((), IconButton::new(Icon::Close, "Close"));
let bar = bar.button((), IconButton::new(Icon::Info, "About"));
if let Some(TitleBarEvent::Picked(())) = bar.show(ui) { close(); }
let dialog = Dialog::new("New item", "Cancel", "Create").strip(StepBar::new(1, 3));
let event = dialog.show(ui, |ui| { Dialog::error(ui, error.as_deref()); Some(ui.add(TextField::new("Name", &mut name))) });
ui.add(PageTitle::new("3 items").status("All saved", Tone::Normal));
ui.add(PageTitle::large("About"));
ui.add(InfoRow::new("Version", "1.0.0").first(true));
ui.add(InfoRow::new("License", "MIT"));
```

## Adding a component
One file in `src/ui/`, exported from `mod.rs`: a builder that follows the module's interface, takes colours and
measures from the tokens, and knows nothing about vaults. Show it live and disabled, with long text, in
`examples/gallery/`, add it here, and test logic (not looks).
