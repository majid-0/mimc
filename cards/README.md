# cards/

Dumps of real cards and the evidence of reading and replaying them.
Rules of this directory:
- One pair per card: <label>.nfc (the dump) and <label>.card.toml (the evidence). The
   label is [a-z0-9_]{1,32}. Nothing else is committed here except this file.
- A committed dump never holds key bytes: Classic keys are ??, MIFARE Ultralight C and NTAG
   passwords are zero. The keys sit in keys.local.toml, which is git-ignored, mode 0600,
   and never committed.
- Do not edit a .nfc or .card.toml by hand. `hw_replay.py --mode cards-clone` writes
   them, `--mode cards-replay --cards-record` adds the replay tables, `--cards-pull`
   takes a changed copy back into the dump.
- A keyed card needs its keys in keys.local.toml before it is cloned or replayed;
   without them its replay is skipped as "keys not available".
- Every card is sensitivity = "personal" unless its card file says "public"; personal
   cards are listed in docs/CARD_PRIVACY.md. Payment-card numbers are masked at clone
   time, permanently.
- Check the directory with: python3 scripts/check_cards.py
- The run commands are in docs/hardware/HOWTO.md, sections "Cards" and
   "Support matrix".
