# util defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_UTIL` | y (when `MIMC`) | 0 B (code only) | Gate for the util layer; always needed. |
| `MIMC_UTIL_TEST_SUPPORT` | y (depends on `ZTEST`) | 0 B (code only, tests only) | Compiles the util function only the tests call (`mimc_ndef_build_wifi_wpa2`), declared in `util/mimc_util_test_support.h`. Never in a product image. |

The util layer has no Kconfig sizes. Buffer capacity is chosen per buffer at the
`MIMC_BUF_DEFINE(name, cap)` site; each buffer costs `cap + DIV_ROUND_UP(cap, 8)` bytes plus
`sizeof(struct mimc_buf)` (12 B on 32-bit). Callers list their own buffers in their module's
`DEFAULTS.md`.

`.bss` budget at default config: 0 B.

## nfc_ndef_build

No Kconfig symbols. `.bss`: 0 B; no static state. Stack: under 100 B per call. The caller's output buffer sets the maximum message (a Type 2 tag holds at most 888 B in NTAG216; `MIMC_NDEF_BUILD_STR_MAX` = 65000 B only bounds the string scan).

## mimc_crypto1

No Kconfig symbols. `.bss`: 0 B; no static state. The cipher state is 8 B (`struct mimc_crypto1`), caller-owned. Stack: under 100 B per call; frames go through the caller's `mimc_buf` (a `{nr}{ar}` frame needs capacity 8, `{at}` 4).

## nfc_isodep_link

No Kconfig symbols; the retry and S(WTX) limits come in through `cfg`. `.bss`: 0 B; no static state (one 2-byte `67 00` constant). `struct mimc_isodep_pcd` 32 B and `struct mimc_isodep_picc` 36 B, caller-owned. Stack: under 120 B per call (one `struct mimc_isodep_block`).
