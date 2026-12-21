# fw1423 — 14.23 offset & calibration derivation suite

Target: derive the `wk_*` offset table and heap-geometry calibration for
firmware **14.23** in the galberik convention (`module = VP - wk_client_ap`,
text-relative), using a retail 14.23 console.

Provenance: `f1-base-magic.html` is derived from
`probes/phase13_webkit/p817-magic-base-discovery.html`; `f2-slots-gadgets.html`
from `probes/phase13_webkit/p808-gadget-scan.html`. The 14.10-specific parts
(hardcoded `RVA_VP=0x724DB28`, rodata XCHK RVAs) are removed or parameterized.
No 14.23 value in this suite is assumed; everything is measured or beacons
`V`/`I` honestly.

## Files

| File | Role | CRASH_CLASS |
|---|---|---|
| `f1-base-magic.html` | ELF-magic scan down from VP → BASE, ehdr + program-header dump, VP coverage check, `RVA_VP` + `RVA_TEXTVP` | HIGH (linear page walk; terminal fault is the guard measurement) |
| `f2-slots-gadgets.html` | vtable slot dump + `.text` gadget scan around vfuncs and across the text segment | HIGH (p808 pipeline class) |

Renderer crashes are expected and normal; the console itself must survive
(userland only). Power-cycle if the guide app wedges (see
`findings/BROWSER_ENTRY_INFRA_2026-10-19.md` §DNS caching).

## 1. Host setup (PC on the same LAN as the console)

Option A — DNS hijack (the repo's proven model, used for the 14.00/14.10 bench):

```bash
# terminal 1: DNS (redirects manuals.playstation.net + ps5.np.playstation.net)
python tools/browser_runner/dns_hijack.py --ip <PC_LAN_IP>

# terminal 2: HTTPS server (auto-generates a self-signed cert if absent)
python tools/browser_runner/serve.py --port 443
```

Point the console's DNS at the PC (Settings → Network → Customize → DNS),
or keep the console DNS and let the hijacker forward upstream. Open the
User's Guide; content loads from `/document/en/ps5/...` on the PC.
Probe URLs (guide WebView): `https://manuals.playstation.net/document/en/ps5/f1-base-magic.html`
(routes are registered in `tools/browser_runner/serve.py` STATIC).

Option B — proxy fallback (Kerlapse model, no DNS change needed): set the
console proxy to `<PC_LAN_IP>:8080` and run a Kerlapse-style `c2.py`/CONNECT
server with a `CN=manuals.playstation.net` cert. Only use if Option A's DNS
cache behavior blocks you; the beacon capture pipeline (`serve.py` JSONL) is
Option A's advantage.

Beacon capture: `serve.py` writes JSONL under `tools/browser_runner/beacon_logs/`.
Copy each session's log to `details/fw1423_<YYYYMMDD>_<HHMMSS>.log` before
analyzing (repo evidence discipline; dated captures per `probes/INDEX.md`).

## 2. Step 1 — f1-base-magic

Load `f1-base-magic.html`. It runs the FontFace UAF pipeline, forges the
CSS read oracle, walks IM → FO → VP, then scans DOWN from VP in 0x4000
strides until a page reads `7f 45 4c 46` (ELF magic). Crash-resume via
ARMDELTA/OKDELTA server state; a mid-scan renderer death resumes on the
next boot automatically.

Key beacons to record per boot:

| Beacon | Meaning |
|---|---|
| `F1-RVA-CANDIDATE-` / `F1-RVA-` | `VP - BASE` (image-relative VP offset) |
| `F1-BASE-`, `F1-VP-` | absolute addresses this boot (ASLR slides) |
| `F1-EHDR-PARSE:` | `etype`, `emachine` (want 0xb7 = EM_AARCH64), `entry`, `phoff`, `phentsize`, `phnum` |
| `F1-PHDR-<i>-RAW=` / `F1-PHDR-<i>:` | every program header, raw + parsed (`type`, `flags`, `vaddr`, `memsz`, `covVP`) |
| `F1-EXECBASE-RVA-` | lowest executable PT_LOAD vaddr |
| `F1-RVA-TEXTVP-` | **`VP - exec_text_base` = the galberik-convention `wk_client_ap` candidate** |
| `F1-GUARD-FINAL-` | mapping bottom margin |
| `F1-PHASE-done-grade-` | M requires EM_AARCH64 + VP coverage + clean phdr parse |

Run **at least 3 boots** (ASLR changes BASE; `RVA_VP`/`RVA_TEXTVP` must be
constant across slides — the p818 cross-slide rule). If grade is `I`/`V`,
check `EHDER-RAW`/`PHDR-*-RAW` in the log: garbled hex means `dec()` mangling
of control bytes — the RAW beacons are still analyzable offline.

## 3. Step 2 — f2-slots-gadgets

Reload with the measured RVA and (if phdr parse succeeded) the text segment:

```
f2-slots-gadgets.html?rva=<F1-RVA-TEXTVP or F1-RVA>&textlo=<exec PT_LOAD p_vaddr-RVA>&textlen=<its p_memsz>&wins=64
```

- `rva=` is mandatory (NEEDRVA otherwise). Use `F1-RVA-TEXTVP-` if the phdr
  map parsed cleanly, else `F1-RVA-` (image-relative) and remember all
  `S*`/`G-` beacons are then image-relative — note which you used.
- Phase D scans ±320B around each unique vtable function; Phase E scans the
  first 4KB of text; Phase F spreads `wins` windows across the text segment.
- `maxrd` default 400; raise for more coverage across multiple boots.

Key beacons: `F2-S<0..8>=` (secondary vtable slot RVAs — candidates for
`wk_function_ap`/`wk_function_slot2` after structural matching), `F2-VTBL-DUMP-LO/HI=`
(raw 80-byte neighborhoods: offset_to_top, RTTI, primary slots), `F2-G-<name>,rva=`
(gadget hits), `F2-BASE-`/`F2-W3-VP=`.

The most-repeated vtable stub RVA across S slots / VTBL dumps is the common
stub → `wk_ret` candidate (on 14.10 it appeared as slots 2/4/5 at 0x1750).

## 4. Beacon → offsets table mapping

| Field | Source | Grade path |
|---|---|---|
| `wk_client_ap` | f1 `RVA-TEXTVP` (constant across ≥3 slides) | [M] after cross-slide agreement |
| `wk_ret` | f2 repeated-stub RVA | [M] when ≥2 boots + stub appears in both VTBL dumps |
| `wk_function_ap`, `wk_function_slot2` | f2 S-slot RVAs matched structurally (ap = the slot whose qword is the function pointer the chain reads; slot2 = the compared value in the ROUNDTRIP_GATE equivalent) | [M] only after the gate check |
| `wk_pivot`, `wk_capture`, pop/store gadgets | f2 `G-` hits; verify instruction semantics offline against the byte context beacons | [M] after byte verification |
| `wk_errno_got`, `wk_strerror_got` | NOT from f1/f2 — needs GOT identification (later live probe or a 14.23 NKWebKit dump) | open |
| `lk_errno`, `lk_close`, `lk_notify` | NOT from f1/f2 — needs libkernel identification | open |

Do not flip `exploit/firmware/offsets/14.23.js` `calibrated` to true until
every field the native stage consumes is filled and gate-checked.

## 5. What this suite does NOT settle

- Whether the FontFace UAF entry even fires on 14.23 (upstream galberik marks
  14.20+ "patched"). If f1/f2 fail at WALK/oracle stages across boots, that
  is the answer, and the entry vector question reopens (see
  `findings/ISSUE_371_1423_CAL_ADD_TRIAGE_2026-12-12.md`, whose reporter
  reached `CAL_ADD` on 14.23 with a galberik-family chain — evidence the
  entry may still fire with different geometry).
- libkernel offsets, GOT slots, pivot/capture semantics (chain design work).
- Heap calibration (next section).

## 6. Step 3 (later) — heap-geometry calibration sweep

`exploit/firmware/calibration/14.23.js` ships the 14.10 anchors as a
starting point (`calibrated: false`). Serve the chain
(`exploit/host/host.py` model) and iterate per unit, watching the chain's
`WINNER` / `STRING_SCAN` / `CTX_SCAN` beacons: adjust `early_string_index` /
`early_dash_index` until `STRING_SCAN hits=1` with `idx` == the wanted index
(the sanechkin79 14.00 sweep converged at 1510/1511; galberik issue #7 needed
bias +2). The runtime `table_shift` term (arw.js, clamp ±6) covers ~±0xFC0
bytes of table landing error; beyond that the anchors must move.
Set `calibrated: true` only after a clean `VERDICT <pid>` + notification.

## 7. Evidence rules

- Every claim from these runs is [M]-external-attributed until the beacon
  logs are committed under `details/` and cross-checked (repo CONTRIBUTING
  grades). No `calibrated: true` without logs.
- Keep the RAW beacons (`EHDER-RAW`, `PHDR-*-RAW`, `VTBL-DUMP-*`) — they are
  the offline-analysis source of truth when JS-side parsing garbles.
## 8. RESULT 2026-12-18 — entry patched on retail 14.23 (NOLEAK)

Both tracks ran on the retail console (192.168.2.197) against 192.168.2.139:

- f1 track: ~20 boots, geometries K=32/PW=80, k=300/pw=300, k=1000/pw=500 —
  every boot `F1-NOLEAK` (no engine pointer at +0x58/+0x68 of any sprayed
  buffer). Log: `details/fw1423_f1_noleak_20261218.log`.
- Chain track: 3 boots @ pairs=800/faceSpray=300 + 8 boots @ galberik bench
  geometry pairs=1700/faceSpray=2000 — trigger and then-getter reentrancy
  fire every boot (`then=true|thenJob=true`) but zero reclaimed carriers:
  `VERDICT INCONCLUSIVE_THENABLE_WINNER_MISS`. Log:
  `details/fw1423_chain_noleak_20261218.log`.

Conclusion: FontFace UAF entry patched on 14.23 (matches upstream galberik
"14.20+ patched"). Sections 5-6 above are moot for this console; the
offsets/calibration scaffolds stay zeroed. Full write-up:
`findings/FW1423_FONTFACE_ENTRY_NOLEAK_2026-12-18.md`. Pivot: validate the
p553 canvas-UAF R/W claim with a discriminator probe (next).

### Pivot result 2026-12-18 (later session): canvas channel ALIVE
`f3-canvas-discriminator.html` — 11/11 rounds `RW_CONFIRMED` on retail
14.23 (spray=80 and 300, 3 boots, 0 crashes). CVE-2026-43720 desynchronized-
getter UAF is NOT patched for this vector; bidirectional R/W via Canvas2D
state (6 doubles + shared props). Evidence:
`details/fw1423_f3_canvas_rw_20261218.log`, write-up:
`findings/FW1423_CANVAS_RW_CONFIRMED_2026-12-18.md`. Offset derivation for
14.23 now proceeds on the canvas channel (p629/p635 prior art), not arw.js.

## f11 — cross-object / cross-size-class reclaim hunt (NOT YET RUN)

The f4–f9 leak sweep tested foreign-type reclaim only once (f4-E:
ArrayBuffer(768), single free path). `f11-cross-object-reclaim.html`
(route `/f11`) sweeps the untested class using the f8 repair-first safety
model so stale-wrapper reads stay crash-safe:

| Phase | Reclaim candidates | Question |
|---|---|---|
| A | ArrayBuffer sizes 256–2048 ×200 | does ANY foreign size class land on the freed context block (not just 768)? |
| B | JSC strings (~120 chars ×2000) | string headers (ptr+len) readable as transform doubles? |
| C | Path2D + ImageData(8,24) pairs | WebKit-zone allocations vs the bmalloc zone-mismatch theory |
| D | repair → free alias carrier → AB spray → late read | the post-repair re-free window f8's pre-spray SEGV could not reach |

Tunables: `?phase=A|B|C|D` (bundle per boot), `?trials=N`, `?spray=N`,
`?hold=ms`. Beacons `F11-`; verdict `LEAK` on any `F11-PTR!` hit.
Pre-registered success criterion (committed before running, see
`findings/FW1423_CANVAS_RW_CONFIRMED_2026-12-18.md` §"Next candidate:
f11"): ≥1 pointer-like qword repeating across ≥2 boots modulo a constant
slide, absent from the fill-pattern control bytes. Negative = exhaustion
claim upgraded from same-type to cross-type within CVE-2026-43720.
CRASH_CLASS: LOW-MODERATE (no pixel-path access; all reads post-repair,
try/catch'd).
