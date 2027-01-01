// SPDX-License-Identifier: MIT
//! Peerdup's window: the desktop app, `peerdup-gtk`.
//!
//! It is a D-Bus client of the daemon (`io.github.theronconrey.Peerdup1`,
//! the interface in `dbus-1/`) and uses nothing else of this crate: no
//! module of the daemon is in this binary, and it reads no file of the
//! daemon's. It is built only with the `gtk` feature (ROADMAP.md, U6).
//!
//! The window shows what `Status` answers. It asks again whenever the
//! daemon sends a signal or changes owner on the bus, and every
//! `REFRESH_SECONDS` besides, for what no signal tells: who is online,
//! how long ago, a share that is gone. What to show for an answer is
//! decided in `words`, where it is tested; this file only draws it.

mod words;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

/// The app's id: its name on the session bus, and the name of its
/// `.desktop` file, its metainfo and its icon.
const APP_ID: &str = "io.github.theronconrey.Peerdup";

/// The daemon: the same three names as `src/ipc.rs`.
const DAEMON_NAME: &str = "io.github.theronconrey.Peerdup1";
const DAEMON_PATH: &str = "/io/github/theronconrey/Peerdup1";
const DAEMON_INTERFACE: &str = "io.github.theronconrey.Peerdup1";

/// How long the daemon gets to answer, in milliseconds. `Status` gives
/// each share three seconds itself.
const CALL_TIMEOUT_MS: i32 = 10_000;

/// How often to ask without being told that something changed.
const REFRESH_SECONDS: u32 = 15;

/// The domain of the app's debug log (`G_MESSAGES_DEBUG=peerdup`).
const LOG_DOMAIN: &str = "peerdup";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|app| {
        let quit = gio::ActionEntry::builder("quit")
            .activate(|app: &adw::Application, _, _| app.quit())
            .build();
        app.add_action_entries([quit]);
        app.set_accels_for_action("app.quit", &["<Control>q"]);
    });
    app.connect_activate(show_window);
    app.run()
}

/// Opens the window, or brings forward the one there is.
fn show_window(app: &adw::Application) {
    if let Some(window) = app.active_window() {
        window.present();
        return;
    }
    let ui = Ui::build(app);
    ui.window.present();
    // The first question may start the daemon; the ones on a timer don't,
    // so that a daemon someone stopped stays stopped.
    ui.refresh(true);
    glib::timeout_add_seconds_local(REFRESH_SECONDS, move || {
        ui.refresh(false);
        glib::ControlFlow::Continue
    });
}

/// The window and what it knows.
struct Ui {
    window: adw::ApplicationWindow,
    /// Two pages: `shares` (the list) and `message`.
    stack: gtk::Stack,
    list: gtk::ListBox,
    message: adw::StatusPage,
    retry: gtk::Button,
    /// The daemon's proxy, once there is a bus to make it on.
    proxy: RefCell<Option<gio::DBusProxy>>,
    /// What is on screen, so that an answer that changes nothing redraws
    /// nothing.
    shown: RefCell<Option<words::View>>,
    /// A question is on its way; `again`: and something changed since it
    /// was asked, so ask once more when it is back.
    asking: Cell<bool>,
    again: Cell<bool>,
    /// Whether the question on its way, or the one after it, may start
    /// the daemon.
    start: Cell<bool>,
}

impl Ui {
    fn build(app: &adw::Application) -> Rc<Self> {
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .valign(gtk::Align::Start)
            .build();
        let clamp = adw::Clamp::builder()
            .child(&list)
            .margin_top(24)
            .margin_bottom(24)
            .margin_start(12)
            .margin_end(12)
            .build();
        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&clamp)
            .build();

        let retry = gtk::Button::builder()
            .label(words::tr("Try Again"))
            .halign(gtk::Align::Center)
            .css_classes(["pill", "suggested-action"])
            .build();
        let message = adw::StatusPage::builder()
            .icon_name(APP_ID)
            .title(words::tr("Peerdup"))
            .description(words::tr("Asking the daemon..."))
            .child(&retry)
            .build();
        retry.set_visible(false);

        let stack = gtk::Stack::new();
        stack.add_named(&message, Some("message"));
        stack.add_named(&scrolled, Some("shares"));

        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&stack));
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title(words::tr("Peerdup"))
            .default_width(520)
            .default_height(480)
            .content(&view)
            .build();

        let ui = Rc::new(Ui {
            window,
            stack,
            list,
            message,
            retry,
            proxy: RefCell::new(None),
            shown: RefCell::new(None),
            asking: Cell::new(false),
            again: Cell::new(false),
            start: Cell::new(false),
        });
        let weak = Rc::downgrade(&ui);
        ui.retry.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.refresh(true);
            }
        });
        ui
    }

    /// Asks the daemon and shows what it says. One question at a time: a
    /// call while one is out is answered by asking once more after it.
    /// `start`: the daemon may be started to answer.
    fn refresh(self: &Rc<Self>, start: bool) {
        if start {
            self.start.set(true);
        }
        if self.asking.replace(true) {
            self.again.set(true);
            return;
        }
        let ui = self.clone();
        glib::spawn_future_local(async move {
            loop {
                ui.again.set(false);
                let answer = ui.ask(ui.start.replace(false)).await;
                let home = glib::home_dir();
                ui.show(words::view(answer, now(), &home.to_string_lossy()));
                if !ui.again.get() {
                    break;
                }
            }
            ui.asking.set(false);
        });
    }

    /// `Status`, or why there is no answer.
    async fn ask(self: &Rc<Self>, start: bool) -> Result<Vec<words::StatusRow>, String> {
        let proxy = self.daemon().await?;
        let flags = if start {
            gio::DBusCallFlags::NONE
        } else {
            gio::DBusCallFlags::NO_AUTO_START
        };
        let reply = proxy
            .call_future("Status", None, flags, CALL_TIMEOUT_MS)
            .await
            .map_err(|e| e.message().to_string())?;
        reply
            .get::<(Vec<words::StatusRow>,)>()
            .map(|(rows,)| rows)
            .ok_or_else(|| words::tr("The daemon's answer wasn't understood."))
    }

    /// The daemon's proxy, made on first use. From then on every signal
    /// of the daemon's, and the daemon coming or going, asks again.
    async fn daemon(self: &Rc<Self>) -> Result<gio::DBusProxy, String> {
        let have = self.proxy.borrow().clone();
        if let Some(proxy) = have {
            return Ok(proxy);
        }
        let proxy = gio::DBusProxy::for_bus_future(
            gio::BusType::Session,
            gio::DBusProxyFlags::DO_NOT_LOAD_PROPERTIES,
            None,
            DAEMON_NAME,
            DAEMON_PATH,
            DAEMON_INTERFACE,
        )
        .await
        .map_err(|e| e.message().to_string())?;
        for signal in ["g-signal", "notify::g-name-owner"] {
            let weak = Rc::downgrade(self);
            proxy.connect_local(signal, false, move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.refresh(false);
                }
                None
            });
        }
        self.proxy.replace(Some(proxy.clone()));
        Ok(proxy)
    }

    /// Draws `view`, unless it is what is there already.
    fn show(&self, view: words::View) {
        if self.shown.borrow().as_ref() == Some(&view) {
            return;
        }
        glib::g_debug!(LOG_DOMAIN, "{}", words::debug_line(&view));
        match &view {
            words::View::Message(m) => {
                self.message.set_title(&m.title);
                self.message.set_description(Some(&m.text));
                self.retry.set_visible(m.retry);
                self.stack.set_visible_child_name("message");
            }
            words::View::Shares(rows) => {
                while let Some(old) = self.list.first_child() {
                    self.list.remove(&old);
                }
                for row in rows {
                    self.list.append(&share_row(row));
                }
                self.stack.set_visible_child_name("shares");
            }
        }
        self.shown.replace(Some(view));
    }
}

/// One share's row: its name, its folder and who else is there, and its
/// state at the end in the state's colour.
fn share_row(row: &words::Row) -> adw::ActionRow {
    let state = gtk::Label::builder()
        .label(row.state.as_str())
        .css_classes([tone_class(row.tone)])
        .build();
    // Names and folders are a person's own text, not markup.
    let widget = adw::ActionRow::builder()
        .use_markup(false)
        .title(row.title.as_str())
        .subtitle(format!("{}\n{}", row.folder, row.detail))
        .subtitle_lines(2)
        .build();
    widget.add_suffix(&state);
    widget
}

/// libadwaita's style class for a state's colour.
fn tone_class(tone: words::Tone) -> &'static str {
    match tone {
        words::Tone::Good => "success",
        words::Tone::Busy => "accent",
        words::Tone::Waiting => "warning",
        words::Tone::Quiet => "dimmed",
        words::Tone::Bad => "error",
    }
}

/// Now, in Unix seconds.
fn now() -> i64 {
    glib::DateTime::now_utc().map_or(0, |t| t.to_unix())
}
