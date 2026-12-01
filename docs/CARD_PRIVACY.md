# Card privacy: no real card in the tree

1. Why: a dump of a real, personal card (its UID, keys or user data) must never be published. Today `cards/` holds only its README: no dump of a real card is in this tree.
2. Before you add a card to `cards/`: use a synthetic or anonymised dump (new UID, user data zeroed, same structure), never a dump of a card that belongs to someone, then re-run the `cards` replay stage (the `verify` profile runs it) so the evidence matches the new SHA. Keys stay in the git-ignored `cards/keys.local.toml`.
3. History: a dump that was ever committed stays readable in git history; removing it from the tree is not enough. A copy you publish must start from a history that never held one.
4. Also check: the evidence JSON files (`docs/hardware/evidence/*.json`: case IDs carry card labels), the `uid` fields of `scripts/hw_replay/boards.toml` and its `port` fields (a placeholder in the tree; the real port comes from `NFC_DK_PORT_<ID>`), and the UIDs in `docs/hardware/RESULTS.md`.
5. The command that lists everything to act on: `python3 scripts/check_cards.py --public-release`

## Personal cards (generated)

<!-- cards:begin -->
none
<!-- cards:end -->
