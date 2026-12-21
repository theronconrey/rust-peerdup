// SPDX-License-Identifier: MIT
//! Peerdup's window: the desktop app, `peerdup-gtk`.
//!
//! It is a D-Bus client of the daemon (`io.github.theronconrey.Peerdup1`,
//! the interface in `dbus-1/`) and uses nothing else of this crate: no
//! module of the daemon is in this binary, and it reads no file of the
//! daemon's. It is built only with the `gtk` feature (ROADMAP.md, U6).

mod words;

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
    let page = adw::StatusPage::builder()
        .icon_name(APP_ID)
        .title(words::tr("Peerdup"))
        .description(words::tr("Asking the daemon..."))
        .build();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    view.set_content(Some(&page));
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(words::tr("Peerdup"))
        .default_width(480)
        .default_height(400)
        .content(&view)
        .build();
    window.present();

    glib::spawn_future_local(async move {
        let line = words::daemon_line(share_count().await);
        page.set_description(Some(&line));
    });
}

/// How many shares the daemon has, or why it didn't say.
async fn share_count() -> Result<usize, String> {
    let proxy = gio::DBusProxy::for_bus_future(
        gio::BusType::Session,
        gio::DBusProxyFlags::NONE,
        None,
        DAEMON_NAME,
        DAEMON_PATH,
        DAEMON_INTERFACE,
    )
    .await
    .map_err(|e| e.message().to_string())?;
    let reply = proxy
        .call_future("Status", None, gio::DBusCallFlags::NONE, CALL_TIMEOUT_MS)
        .await
        .map_err(|e| e.message().to_string())?;
    // The reply is one value, the array of rows.
    Ok(reply.child_value(0).n_children())
}
