// SPDX-License-Identifier: MIT
//! What the window says. Every string a person reads comes from here, so
//! that translating the app is a change to `tr` and nothing else
//! (ROADMAP.md, U6). What to say is decided here too, in plain functions
//! that a test can call without a window.

/// The text to show for `msgid`. Until the app is translated, the text
/// itself.
pub fn tr(msgid: &'static str) -> String {
    msgid.to_string()
}

/// One share as D-Bus `Status` gives it: id, name, folder, state, the
/// reason for a `problem` (else empty), other members, how many are
/// online, and when the files last changed (Unix seconds; 0: never).
pub type StatusRow = (String, String, String, String, String, u32, u32, i64);

/// What the window shows: the shares, or one message in their place.
#[derive(Debug, PartialEq, Eq)]
pub enum View {
    Shares(Vec<Row>),
    Message(Message),
}

/// A message in place of the shares. `retry`: whether to offer asking
/// the daemon again, which also starts it.
#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub title: String,
    pub text: String,
    pub retry: bool,
}

/// One share's row.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    /// The share's name; its id when it has none.
    pub title: String,
    /// Its folder, with the home directory as `~`.
    pub folder: String,
    /// Its state, in words for a person.
    pub state: String,
    pub tone: Tone,
    /// Who else is there and when the files last changed.
    pub detail: String,
}

/// How a state should look: the colour of its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Busy,
    Waiting,
    Quiet,
    Bad,
}

/// What to show for the daemon's answer to `Status`, or for why there
/// was none. `now` is Unix seconds; `home` the home directory.
pub fn view(answer: Result<Vec<StatusRow>, String>, now: i64, home: &str) -> View {
    match answer {
        Err(why) => View::Message(Message {
            title: tr("The daemon isn't answering"),
            text: plain_error(&why).to_string(),
            retry: true,
        }),
        Ok(shares) if shares.is_empty() => View::Message(Message {
            title: tr("No shares yet"),
            text: tr("Add a folder with: rust-peerdup add NAME FOLDER"),
            retry: false,
        }),
        Ok(shares) => {
            let mut rows: Vec<Row> = shares.iter().map(|s| row(s, now, home)).collect();
            rows.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.folder.cmp(&b.folder)));
            View::Shares(rows)
        }
    }
}

/// One share's row.
pub fn row(share: &StatusRow, now: i64, home: &str) -> Row {
    let (id, name, folder, state, why, others, online, changed_at) = share;
    let (state, tone) = state_words(state, why);
    Row {
        title: if name.is_empty() {
            id.clone()
        } else {
            name.clone()
        },
        folder: tilde(folder, home),
        state,
        tone,
        detail: format!(
            "{} · {}",
            members(*others, *online),
            changed(now, *changed_at)
        ),
    }
}

/// The daemon's state word, for a person. The daemon's words are part of
/// its interface (`synced`, `syncing`, `waiting for a key`, `paused`,
/// `problem`); one this app doesn't know is shown as it came.
pub fn state_words(state: &str, why: &str) -> (String, Tone) {
    match state {
        "synced" => (tr("Synced"), Tone::Good),
        "syncing" => (tr("Syncing"), Tone::Busy),
        "waiting for a key" => (tr("Waiting for a key"), Tone::Waiting),
        "paused" => (tr("Paused"), Tone::Quiet),
        "problem" if why.is_empty() => (tr("Problem"), Tone::Bad),
        "problem" => (tr("Problem: {why}").replace("{why}", why), Tone::Bad),
        other => (other.to_string(), Tone::Quiet),
    }
}

/// Who else is in the share.
pub fn members(others: u32, online: u32) -> String {
    match others {
        0 => tr("Only this machine"),
        1 if online == 0 => tr("1 other machine, offline"),
        1 => tr("1 other machine, online"),
        n => tr("{online} of {n} other machines online")
            .replace("{online}", &online.to_string())
            .replace("{n}", &n.to_string()),
    }
}

/// When the files last changed (Unix seconds; `then` 0 or less: never).
pub fn changed(now: i64, then: i64) -> String {
    if then <= 0 {
        return tr("no files yet");
    }
    let secs = (now - then).max(0);
    let (text, n) = match secs {
        0..=59 => return tr("changed just now"),
        60..=3599 => (tr("changed {n} min ago"), secs / 60),
        3600..=86_399 => (tr("changed {n} h ago"), secs / 3600),
        _ => (tr("changed {n} d ago"), secs / 86_400),
    };
    text.replace("{n}", &n.to_string())
}

/// `path` with the home directory written `~`, as a file manager shows
/// it. A path that only starts with the same letters is left alone.
pub fn tilde(path: &str, home: &str) -> String {
    let home = home.trim_end_matches('/');
    if home.is_empty() {
        return path.to_string();
    }
    match path.strip_prefix(home) {
        Some("") => "~".to_string(),
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    }
}

/// A D-Bus error's message without GLib's prefix
/// (`GDBus.Error:<error name>: `), which means nothing to a person.
pub fn plain_error(message: &str) -> &str {
    message
        .strip_prefix("GDBus.Error:")
        .and_then(|rest| rest.split_once(": "))
        .map_or(message, |(_name, text)| text)
}

/// A line for the debug log: each share and its state as the daemon
/// said it, or the message shown. `tests/ui-start.sh` reads it, since
/// nothing there can see the window.
pub fn debug_line(view: &View) -> String {
    match view {
        View::Message(m) => format!("showing a message: {}", m.title),
        View::Shares(rows) => {
            let shares: Vec<String> = rows
                .iter()
                .map(|r| format!("{}={}", r.title, r.state))
                .collect();
            format!("showing shares: {}", shares.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const HOME: &str = "/home/ada";

    fn share(name: &str, state: &str, why: &str) -> StatusRow {
        (
            "abcd1234".to_string(),
            name.to_string(),
            "/home/ada/Sync/demo".to_string(),
            state.to_string(),
            why.to_string(),
            2,
            1,
            NOW - 300,
        )
    }

    #[test]
    fn a_share_becomes_a_row() {
        assert_eq!(
            row(&share("demo", "synced", ""), NOW, HOME),
            Row {
                title: "demo".to_string(),
                folder: "~/Sync/demo".to_string(),
                state: "Synced".to_string(),
                tone: Tone::Good,
                detail: "1 of 2 other machines online · changed 5 min ago".to_string(),
            }
        );
    }

    #[test]
    fn a_share_without_a_name_shows_its_id() {
        assert_eq!(row(&share("", "synced", ""), NOW, HOME).title, "abcd1234");
    }

    /// Every word `Status` can say (daemon/status.rs) has words here.
    #[test]
    fn every_state_of_the_daemon_has_words() {
        let cases = [
            ("synced", "", "Synced", Tone::Good),
            ("syncing", "", "Syncing", Tone::Busy),
            ("waiting for a key", "", "Waiting for a key", Tone::Waiting),
            ("paused", "", "Paused", Tone::Quiet),
            ("problem", "busy", "Problem: busy", Tone::Bad),
            ("problem", "", "Problem", Tone::Bad),
        ];
        for (state, why, words, tone) in cases {
            assert_eq!(state_words(state, why), (words.to_string(), tone));
        }
    }

    #[test]
    fn a_state_this_app_does_not_know_is_shown_as_it_came() {
        assert_eq!(
            state_words("resting", ""),
            ("resting".to_string(), Tone::Quiet)
        );
    }

    #[test]
    fn members_in_words() {
        assert_eq!(members(0, 0), "Only this machine");
        assert_eq!(members(1, 0), "1 other machine, offline");
        assert_eq!(members(1, 1), "1 other machine, online");
        assert_eq!(members(3, 0), "0 of 3 other machines online");
    }

    #[test]
    fn when_the_files_changed() {
        assert_eq!(changed(NOW, 0), "no files yet");
        assert_eq!(changed(NOW, NOW - 5), "changed just now");
        assert_eq!(changed(NOW, NOW + 60), "changed just now");
        assert_eq!(changed(NOW, NOW - 3599), "changed 59 min ago");
        assert_eq!(changed(NOW, NOW - 7200), "changed 2 h ago");
        assert_eq!(changed(NOW, NOW - 3 * 86_400), "changed 3 d ago");
    }

    #[test]
    fn the_home_directory_is_a_tilde() {
        assert_eq!(tilde("/home/ada/Sync", HOME), "~/Sync");
        assert_eq!(tilde("/home/ada", HOME), "~");
        assert_eq!(tilde("/home/ada/Sync", "/home/ada/"), "~/Sync");
        assert_eq!(tilde("/home/adam/Sync", HOME), "/home/adam/Sync");
        assert_eq!(tilde("/srv/sync", HOME), "/srv/sync");
        assert_eq!(tilde("/srv/sync", ""), "/srv/sync");
    }

    #[test]
    fn shares_are_in_order_of_name() {
        let view = view(
            Ok(vec![
                share("zebra", "synced", ""),
                share("apple", "paused", ""),
            ]),
            NOW,
            HOME,
        );
        let View::Shares(rows) = &view else {
            panic!("{view:?}");
        };
        let titles: Vec<&str> = rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(titles, ["apple", "zebra"]);
        assert_eq!(
            debug_line(&view),
            "showing shares: apple=Paused, zebra=Synced"
        );
    }

    #[test]
    fn no_shares_is_a_message_that_says_how_to_add_one() {
        let View::Message(m) = view(Ok(Vec::new()), NOW, HOME) else {
            panic!("not a message");
        };
        assert_eq!(m.title, "No shares yet");
        assert!(m.text.contains("rust-peerdup add"), "{}", m.text);
        assert!(!m.retry);
    }

    #[test]
    fn no_answer_is_a_message_with_the_reason_and_a_retry() {
        let why =
            "GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable";
        let view = view(Err(why.to_string()), NOW, HOME);
        assert_eq!(
            view,
            View::Message(Message {
                title: "The daemon isn't answering".to_string(),
                text: "The name is not activatable".to_string(),
                retry: true,
            })
        );
        assert_eq!(
            debug_line(&view),
            "showing a message: The daemon isn't answering"
        );
    }

    #[test]
    fn an_error_without_the_prefix_is_left_alone() {
        assert_eq!(plain_error("Timeout was reached"), "Timeout was reached");
        assert_eq!(plain_error("GDBus.Error:odd"), "GDBus.Error:odd");
    }
}
