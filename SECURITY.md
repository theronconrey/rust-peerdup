# Security policy

rust-peerdup handles encryption keys and syncs files between machines, so
security reports are welcome and taken seriously.

## Reporting a vulnerability

Report privately through GitHub:
**[open a private security advisory](https://github.com/theronconrey/rust-peerdup/security/advisories/new)**.
Please don't open a public issue or pull request for a vulnerability.

Include what you can of:

- the version (`rpm -q rust-peerdup`, or the git commit),
- what an attacker needs (a peer on the share, a revoked member, someone on
  the same machine, someone on the network, someone holding a ticket),
- what they get, and steps or a proof of concept.

Never include real invite tickets, `identity.key` or `keys.bin`; make
throwaway ones.

You'll get an acknowledgement within a week. Fixes are released through
the [theronconrey/peerdup](https://copr.fedorainfracloud.org/coprs/theronconrey/peerdup/)
Copr project, and the advisory is published once a fixed build is
available.

## Supported versions

rust-peerdup is pre-1.0. Only the latest release and `main` get security
fixes.

## Who is trusted

A share is for your own machines and people you trust.

- **Members are trusted** for as long as they are members. rust-peerdup
  does not try to protect a share from a member who is still in it: a
  member with write access can change or delete the share's files, and a
  misbehaving member can disrupt sync for the others. The answer to that
  is `share-revoke`.
- **A revoked member, or one that left, is not trusted** from then on. It
  keeps what it already had, and must not be able to read what is added
  afterwards or to connect.
- **Nobody else is trusted**: other machines on the network, relays, and
  anyone without an invite must learn neither file contents nor names,
  and must not be able to change a share or who is in it.

A report about something a current member can do to its own share is
welcome but will usually be answered with "revoke them". A report about
what a revoked member, a relay or an outsider can do is a vulnerability.

## Known limitations

These are known and tracked, so they don't need a report (new angles on
them do):

- By default peers that can't connect directly meet through n0's public
  relays, which see who talks to whom (not what). `--relay-url` changes
  this.
- Some vendored crates bring their own crypto and CA list instead of
  following Fedora's crypto-policies (CONTRIBUTING.md, section 3).
- A member that is offline (or cut off) while someone is revoked still
  trusts the revoked peer until the revocation reaches it. Until then it
  serves the revoked peer anything it writes, under the old key, and may
  pass on that peer's changes; once it catches up it re-encrypts them
  under the new key and other members accept them. Up-to-date members
  refuse anything new under the old key, so they don't spread it, but
  only the revocation reaching the lagging member stops the direct path.
  Details in `INTEGRATION_NOTES.md`, "Old keys after revocation".
- A peer revoked from one share that is still a member of another share
  on the same daemon has its connection closed once and may reconnect.
  It can't fetch that share's files or decrypt anything new, and once the
  key rotates the share's announces, presence, settings and auth log move
  to a topic derived from the new key, which it can't name. It can still
  hear the share's lobby topic: that key rotations happen, who signs them
  and which member ids receive them (each envelope names its recipient),
  the ops that made the rotator an Owner, and members' own leave ops.
  Members that haven't heard of the revocation yet still talk to it on
  the old topic until the rotation reaches them (`INTEGRATION_NOTES.md`,
  "Members-only connections" and "Epoch topics").
- Shares made before random topics (ticket v4) keep a lobby topic
  derived from their name, which others can guess (their content topics
  derive from their keys); re-create them to get
  a random one (`INTEGRATION_NOTES.md`, "Share identity and topics").
- Two Owners revoking or rotating at the same moment can leave the share
  unable to publish until one of them runs `share-rotate-key` (it fails
  closed; see "Old keys after revocation").
- Leaving a share (`share-leave`) is not a revocation of trust. The
  leaver keeps everything it had up to its leave, including every key up
  to the epoch current then, and can read anything encrypted under those
  keys that it gets hold of. An Owner's daemon rotates the key after the
  leave, so content added later is under a key the leaver doesn't get;
  until that key arrives the other members publish nothing new. Revoke a
  member you no longer trust (`share-revoke`). The only Owner can't
  leave, but two Owners leaving at the same moment can leave a share with
  no Owner, which can then never rotate or publish again
  (`INTEGRATION_NOTES.md`, "Members leave on their own"). Until a member
  confirms the leave, the leaver keeps a small tombstone with the share's
  topic secret and its signed removal (0600, in its data directory).

- With an idle timeout (`share-set --idle-timeout`), being offline for
  longer than the timeout counts as leaving: an Owner's daemon removes
  the member and rotates the key, and the member has to be invited again.
  Owners are never removed this way. Last-seen times are shared with
  every member of the share (rounded down to the hour), so members learn
  roughly when each other member was last online; the share's members
  could see much of that from gossip already. Any member can keep
  another member from looking idle (it can claim it saw it up to now),
  and colluding members can keep someone in a share indefinitely; that is
  accepted. No member can make another look idle: views only ever move
  a time later, never past the receiver's clock. An Owner whose view is
  wrong can remove members early; Owners are trusted
  (`INTEGRATION_NOTES.md`, "Idle members").
  An Owner's daemon removes no one while the members online say its clock is off by more than 10 minutes, or none are online to say; members lying about their clocks together can defeat that check ("Clock check").

The threat model is in `INTEGRATION_NOTES.md` ("Threat model: wire-only").
