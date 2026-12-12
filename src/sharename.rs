// SPDX-License-Identifier: MIT
//! Finding a share by what a person types: its name, its id, or the start
//! of its id. A name is a label (`ShareConfig::name`); it selects nothing
//! on the network and two machines may use the same one for different
//! shares. On one machine a name is kept unique for new shares, so that it
//! always means one share here.

use std::fmt;

/// A share this machine has, as far as finding it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub id: String,
    pub name: String,
    pub path: String,
}

/// What `refuse_taken` tells the person to do, for each way a share
/// arrives.
pub const ADD_ANOTHER: &str = "give the new share another name";
pub const JOIN_ANOTHER: &str = "join it under another name with share-join --name";

/// The shares in `configs`, as far as finding one goes.
pub fn of_configs(configs: &[crate::share::ShareConfig]) -> Vec<Known> {
    configs
        .iter()
        .map(|c| Known {
            id: c.id.clone(),
            name: c.name.clone(),
            path: c.root_path.display().to_string(),
        })
        .collect()
}

/// The shortest start of an id that is tried as one. Shorter input is
/// only ever a name.
pub const MIN_ID_PREFIX: usize = 4;

/// Why what was typed doesn't pick a share.
#[derive(Debug, PartialEq, Eq)]
pub enum NoMatch {
    /// No share has that name, that id, or an id starting with it.
    Unknown { typed: String, have: Vec<Known> },
    /// More than one share does.
    Several {
        typed: String,
        candidates: Vec<Known>,
    },
}

fn list(f: &mut fmt::Formatter<'_>, shares: &[Known]) -> fmt::Result {
    for s in shares {
        write!(f, "\n  {}  {}  {}", s.id, s.name, s.path)?;
    }
    Ok(())
}

impl fmt::Display for NoMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoMatch::Unknown { typed, have } if have.is_empty() => {
                write!(f, "no share {typed:?}: this machine has no shares")
            }
            NoMatch::Unknown { typed, have } => {
                write!(f, "no share {typed:?}; this machine has:")?;
                list(f, have)
            }
            NoMatch::Several { typed, candidates } => {
                write!(f, "{typed:?} fits more than one share; use the id:")?;
                list(f, candidates)
            }
        }
    }
}

impl std::error::Error for NoMatch {}

/// The id of the share `typed` means: an exact id; else the share with
/// that name, if exactly one has it; else the share whose id starts with
/// it, if exactly one does. A name is tried before an id prefix, so a
/// share named `cafe` is found by `cafe` even when another's id starts
/// with those letters.
pub fn resolve(typed: &str, shares: &[Known]) -> Result<String, NoMatch> {
    if let Some(s) = shares.iter().find(|s| s.id == typed) {
        return Ok(s.id.clone());
    }
    let named: Vec<&Known> = shares
        .iter()
        .filter(|s| !typed.is_empty() && s.name == typed)
        .collect();
    let found = if named.is_empty() && typed.len() >= MIN_ID_PREFIX {
        shares.iter().filter(|s| s.id.starts_with(typed)).collect()
    } else {
        named
    };
    match found.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(NoMatch::Unknown {
            typed: typed.to_owned(),
            have: shares.to_vec(),
        }),
        several => Err(NoMatch::Several {
            typed: typed.to_owned(),
            candidates: several.iter().map(|s| (*s).clone()).collect(),
        }),
    }
}

/// The share on this machine that already has `name`, if one does.
pub fn taken<'a>(name: &str, shares: &'a [Known]) -> Option<&'a Known> {
    shares.iter().find(|s| s.name == name)
}

/// Refuse a new share whose name this machine already uses. `how` says
/// what to do instead, for the command that asked.
pub fn refuse_taken(name: &str, shares: &[Known], how: &str) -> Result<(), String> {
    match taken(name, shares) {
        None => Ok(()),
        Some(s) => Err(format!(
            "this machine already has a share named {name:?} ({}, {}); {how}",
            s.id, s.path
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(id: &str, name: &str) -> Known {
        Known {
            id: id.to_owned(),
            name: name.to_owned(),
            path: format!("/srv/{name}"),
        }
    }

    fn shares() -> Vec<Known> {
        vec![
            known("aaaa111122223333", "photos"),
            known("aaaa999900001111", "notes"),
            known("bbbb000011112222", "cafe"),
            known("cafe000011112222", "music"),
        ]
    }

    #[test]
    fn a_share_is_found_by_name_id_or_the_start_of_its_id() {
        let s = shares();
        assert_eq!(resolve("photos", &s).unwrap(), "aaaa111122223333");
        assert_eq!(resolve("aaaa999900001111", &s).unwrap(), "aaaa999900001111");
        assert_eq!(resolve("bbbb", &s).unwrap(), "bbbb000011112222");
        assert_eq!(resolve("aaaa1", &s).unwrap(), "aaaa111122223333");
        // A name wins over the start of another share's id.
        assert_eq!(resolve("cafe", &s).unwrap(), "bbbb000011112222");
        assert_eq!(resolve("cafe0", &s).unwrap(), "cafe000011112222");
    }

    #[test]
    fn what_fits_no_share_or_several_is_an_error_that_lists_them() {
        let s = shares();
        match resolve("aaaa", &s) {
            Err(NoMatch::Several { candidates, .. }) => {
                let ids: Vec<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
                assert_eq!(ids, ["aaaa111122223333", "aaaa999900001111"]);
            }
            other => panic!("{other:?}"),
        }
        match resolve("video", &s) {
            Err(e @ NoMatch::Unknown { .. }) => {
                let text = e.to_string();
                assert!(text.contains("\"video\""), "{text}");
                assert!(
                    text.contains("aaaa111122223333  photos  /srv/photos"),
                    "{text}"
                );
            }
            other => panic!("{other:?}"),
        }
        // Too short to be the start of an id, and nobody's name.
        assert!(matches!(resolve("bbb", &s), Err(NoMatch::Unknown { .. })));
        assert!(matches!(resolve("", &s), Err(NoMatch::Unknown { .. })));
        // Names are exact: no prefixes, no case folding.
        assert!(matches!(resolve("phot", &s), Err(NoMatch::Unknown { .. })));
        assert!(matches!(
            resolve("Photos", &s),
            Err(NoMatch::Unknown { .. })
        ));
        assert_eq!(
            resolve("photos", &[]).unwrap_err().to_string(),
            "no share \"photos\": this machine has no shares"
        );
    }

    #[test]
    fn shares_made_before_names_were_unique_are_told_apart_by_id() {
        let mut s = shares();
        s.push(known("dddd000011112222", "photos"));
        match resolve("photos", &s) {
            Err(e @ NoMatch::Several { .. }) => {
                let text = e.to_string();
                assert!(text.contains("aaaa111122223333"), "{text}");
                assert!(text.contains("dddd000011112222"), "{text}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(resolve("dddd", &s).unwrap(), "dddd000011112222");
    }

    #[test]
    fn a_name_this_machine_uses_is_refused_for_a_new_share() {
        let s = shares();
        assert!(refuse_taken("video", &s, "pick another").is_ok());
        let e = refuse_taken("photos", &s, "pick another with --name").unwrap_err();
        assert!(e.contains("\"photos\""), "{e}");
        assert!(e.contains("aaaa111122223333"), "{e}");
        assert!(e.ends_with("pick another with --name"), "{e}");
        assert_eq!(
            taken("notes", &s).map(|k| k.id.as_str()),
            Some("aaaa999900001111")
        );
    }
}
