// SPDX-License-Identifier: MIT
//! What the window says. Every string a person reads comes from here, so
//! that translating the app is a change to `tr` and nothing else
//! (ROADMAP.md, U6).

/// The text to show for `msgid`. Until the app is translated, the text
/// itself.
pub fn tr(msgid: &'static str) -> String {
    msgid.to_string()
}

/// The line under the title: what the daemon said about its shares, or
/// that it didn't answer and why.
pub fn daemon_line(shares: Result<usize, String>) -> String {
    match shares {
        Ok(0) => tr("The daemon is running. There are no shares yet."),
        Ok(1) => tr("The daemon is running, with 1 share."),
        Ok(n) => tr("The daemon is running, with {n} shares.").replace("{n}", &n.to_string()),
        Err(why) => format!(
            "{}\n{}",
            tr("The daemon isn't answering."),
            plain_error(&why)
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_counts_shares() {
        assert_eq!(
            daemon_line(Ok(0)),
            "The daemon is running. There are no shares yet."
        );
        assert_eq!(daemon_line(Ok(1)), "The daemon is running, with 1 share.");
        assert_eq!(
            daemon_line(Ok(12)),
            "The daemon is running, with 12 shares."
        );
    }

    #[test]
    fn the_line_says_why_the_daemon_did_not_answer() {
        let line = daemon_line(Err(
            "GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable"
                .to_string(),
        ));
        assert_eq!(
            line,
            "The daemon isn't answering.\nThe name is not activatable"
        );
    }

    #[test]
    fn an_error_without_the_prefix_is_left_alone() {
        assert_eq!(plain_error("Timeout was reached"), "Timeout was reached");
        assert_eq!(plain_error("GDBus.Error:odd"), "GDBus.Error:odd");
    }
}
