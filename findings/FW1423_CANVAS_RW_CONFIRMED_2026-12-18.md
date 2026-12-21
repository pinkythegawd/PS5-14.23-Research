# FW 14.23 — Canvas2D UAF bidirectional R/W CONFIRMED on retail console (2026-12-18)

Status: **reporter-grade POSITIVE result**, with committed beacon logs.
The Canvas2D desynchronized-getter UAF (CVE-2026-43720 family, p552/p553
mechanism) is ALIVE on retail PS5 FW 14.23 (console 192.168.2.197).
Contradicts the repo record marking this CVE "patched in 14.22" — that
record does not hold for this vector on 14.23.

## Evidence

Probe: `probes/fw1423/f3-canvas-discriminator.html` (p553 adapted with the
self-readback false-positive path explicitly defanged; see probe header).
Delivery: dns_hijack (192.168.2.139) + serve.py --port 443 + User's Guide.
Log: `details/fw1423_f3_canvas_rw_20261218.log`
(11× REVERSE-OK, 3× VERDICT RW_CONFIRMED, 0 crashes).

Three boots: spray=80/rounds=3, spray=80/rounds=3, spray=300/rounds=5.
Every one of the 11 rounds:

- `TRIGGER getter=1|inner=true|outer=true|same=false` — reentrant
  getContext yields a DISTINCT wrapper (unpatched signature; patched WebKit
  returns the cached context → same=true → PATCHED verdict).
- `CHANNEL-OK` — stale wrapper reads the spray sentinel transform.
- `ALIAS-FOUND spray[N]` — a spray canvas shows values written THROUGH the
  stale wrapper (N varied per round: 13, 6, 9, 7, 15, 9, 18, 20, 19, 12, 6).
- `REVERSE-OK` — writing through spray[N] is visible through the stale
  wrapper: FULL BIDIRECTIONAL R/W.
- `PROP-ALIAS` — `lineWidth=31337.5` written via stale reads back via the
  alias context (property-level aliasing, not only the 6-double matrix).

Two distinct canvas ELEMENTS sharing one backing state = genuine UAF
reclaim. The non-diagnostic self-readback (p553's old WRITE-OK trap) was
emitted separately and never used as evidence.

## What this primitive is

- Channel: CanvasRenderingContext2D state of the reclaimed block —
  transform matrix = 6 controllable doubles (48 bytes) readable/writable
  both directions, plus shared state fields (lineWidth et al.).
- Reclaim: same-type (Canvas2D) reclaim with a small spray (80 canvases
  sufficed; 300 also 100%).
- Stability: 11/11 rounds, no renderer crash across 3 boots.

## Consequence for the 14.23 goal

The FontFace/WebKit-ARW entry is dead on 14.23 (see
`FW1423_FONTFACE_ENTRY_NOLEAK_2026-12-18.md`), so the repo's offsets/
calibration pipeline cannot be fed by arw.js. This canvas channel replaces
it as the live measurement primitive: offset/calibration derivation for
14.23 must be rebuilt on top of it.

Repo prior art for the next phase (all previously run on 14.00/14.10):
- `details/phase13_webkit/p629_canvas2d_offset_map_20261105.txt` —
  Canvas2D field offset map.
- p635b–p635f family (`findings/ALL_PROBES.md`): CVE-2026-43720 info-leak
  escalation, spray-before-read, Phase E double-free→ArrayBuffer, Phase F
  offset mapping, save/restore stack desync.

Next: re-run the p629/p635 escalation family against 14.23 via this
channel to obtain addrof/pointer leaks, then derive the
`exploit/firmware/offsets/14.23.js` fields (wk_client_ap, wk_ret, slots,
gadgets) by live measurement.

## Escalation results 2026-12-18 (same session, p635 + p629 on 14.23)

Log: `details/fw1423_p635_p629_20261218.log`. Zero crashes.

- p635 (BMR-outer trigger, 8 boots): `P4 *** ALIAS ***` 8/8 (spray[9]/[18]/
  [7]/[17]...); `P5 lw:Y rev:Y ml:Y ga:Y fs:Y | P5-TX eq=true | P5-SR
  top=333` every boot — full bidirectional field R/W + save/restore.
  `P6 px=0,0,0,0` 8/8 — the 4x4 pixel probe does NOT reach the bitmap via
  the BMR-outer variant. `P7 stack=1,1,1,1,1,1` — no stack desync via this
  variant.
- p629 (offset map, 2 boots): `HIT spray[N] MATCH ALL-MATCH` — 15+ fields
  bidirectional (matrix a-f, lineWidth, globalAlpha, miterLimit,
  shadowOffsetX/Y, lineDashOffset); `CANVAS-ID inner.canvas===spray:true`
  — full object reclaim (canvas identity swapped); per-wrapper save/restore
  stacks (not shared); string/font channels alias (fillStyle, font,
  measureText widths); **`UAF2-PIX r0=0,255,0` / `UAF2-FAR
  rgba=0,255,0,255` — the second-UAF pixel channel WORKS on 14.23** (the
  byte channel exists; p635 P6's trigger geometry just misses it).

Next: f4 (`probes/fw1423/f4-canvas-doublefree.html`, p635d adapted to
serve.py beacons) — Phase E double-free→ArrayBuffer(768) marker/pointer
scan (the address-leak path) + Phase F offset map.

## f4 results 2026-12-18 (6 boots, zero crashes)

Log: `details/fw1423_f4_20261218.log`.

- **Phase E (double-free→ArrayBuffer): NEGATIVE 6/6.** Trigger+alias+markers
  all work (`E-VERIFY alias.lw=1094795585`=0x41414141 through alias),
  `innerE` survives the free (`lw=1 still alive`), but `E-RESULT no markers
  or pointers` and `E-NO-CROSS` every boot — the AB(768) spray does not
  reclaim the freed context block on 14.23 (matches xref's "AB cross-zone
  fails (bmalloc)" note; the width=0/removeChild/GC-pressure free likely
  never produces an allocator-visible free of the C++ object).
- **Phase F (offset map): POSITIVE 6/6.** `F-MAP` lw/ml/ga/ldo/tx.a-f all
  true; `F-REV` true; all 8 string channels alias (fillStyle, strokeStyle,
  font, textAlign, textBaseline, GCO, lineCap, lineJoin); `F-HEX` raw
  double bits deterministic. Quirk: `sb:false sox:false soy:false` —
  shadowBlur/shadowOffsetX/Y do NOT round-trip (p635e already documented
  "shadow* do NOT alias — different storage"; consistent).

## Escalation status per xref (details/analysis/batch1_cve2026_43720_xref.md)

Canvas UAF = constrained R/W (48B transform + properties). The SOLE blocker
to arbitrary R/W is an **info leak** (heap pointer as JS number). The
FontFace parallel leak path is dead on 14.23, so the leak must come from:
(a) p635e strategies (pixel readback / shadow mismatch / gradient-pattern
objects / toDataURL / dual-UAF overlap), (b) intermediate-object reclaim,
or (c) Prolapse's leak technique (11.60–13.60; repo analysis in
findings/2026-10-25/11_LAPSE_PROLAPSE_IDENTIFICATION.md et al.).
## f5 results 2026-12-18 (5 boots, 0 crashes; details/fw1423_f5_20261218.log)

Probe: `probes/fw1423/f5-canvas-infoleak.html` (p635e port, F5- beacons).

- **A pixels: CLEAN.** `A-CROSS-DRAW` bidirectional confirmed (inner draws
  green → alias reads `0,255,0,255`); no anomalies / pointer fragments.
- **B shadow: `B-SHADOW-SYNCED` 5/5 — shadowBlur/sox/soy DO alias on 14.23**
  with EXACT values both directions (3333/4444/5555 → exact; 7777/8888/9999
  → exact). Contradicts the p635e-era "shadow* does NOT alias" note; the
  f4/p629 `sb:false` negatives were artifacts of those probes' write
  patterns/ordering. No B-PTR — values are exact, not pointer-like.
- **C gradient/pattern: opaque** (`[object CanvasGradient]`/`[object
  CanvasPattern]`, identity preserved); `createImageData(16,16)` fully
  zeroed (0/1024 nonzero) — no uninit-backing leak.
- **D toDataURL: `D-SAME: YES`** — identical serialization (shared bitmap
  confirmed), no leak.
- **E double-UAF: `E-ADJACENT: gap=1` EVERY boot** ([5]/[6], [12]/[13],
  [12]/[13], [5]/[6], [6]/[7]) — two UAFs reliably reclaim ADJACENT spray
  contexts. No overlap channel (separate objects).
- VERDICT: no info leak via pixels/shadow/gradient/toDataURL/double-UAF.

## Next probe: f6 (p635g port) — probes/fw1423/f6-canvas-leak3.html, route /f6

p635g = p635e+f lessons (p635f phase B CRASHED on 100 deep saves → deep
saves removed here). Channels: A) safe adjacent extreme-double bleed
(exploits E-ADJACENT gap=1), B) putImageData DEADBEEF confusion, C)
measureText + odd fonts, D) isPointInPath complex path, E) setLineDash
100-elem separate allocation, F) resize 64→256 stale-backing f64 scan.
If f6 clean (p635h header: all 6 same-type-reclaim paths were clean on
14.00/14.10), follow with p635h (BMR transferFromImageBitmap family).

## f6 results 2026-12-18 (11 boots, 0 crashes; details/fw1423_f6_20261218.log)

Probe: `probes/fw1423/f6-canvas-leak3.html` (p635g port, F6- beacons).
**VERDICT: CLEAN 11/11 — all six same-type-reclaim leak channels closed on 14.23.**

- A adjacent bleed: `A-ALIASES gap=1` 10/11 (one boot gap=0 → skipped);
  `A-CHANGES: NONE` — extreme doubles (1e308/1.5e308/1e100…) through lo do
  NOT bleed into adjacent hi ctx; `A-HI-READ`/`A-HEX` all exact defaults
  (lw=5678.5=40b62e8000000000 etc.), no PTR.
- B putImageData: `mismatch=0/4096` — DEADBEEF round-trips exactly.
- C measureText: width=270 exact; all metrics real font values; odd fonts
  sanitized (`999999px a]]]` → `48px serif` fallback). No PTR.
- D path: `inPath(20,20)=true inStroke=true`; complex `row=01111111` —
  path built via alias evaluates correctly through dangling inner.
- E lineDash: `len=100 all match`; `E-REV len=6 [0]=11.11` = spec
  odd-length dash duplication (3→6), NOT a leak.
- F resize 64→256: `nonzero=0/65536`, `no pointer-like f64` — new backing
  fully zeroed.
- Consistent with p635h header prior art (all 6 paths clean on 14.00/14.10).

## Next probe: f7 (p635h port) — probes/fw1423/f7-canvas-bmr.html, route /f7

Probes the BITMAPRENDERER side of the confused pair (untested by f4–f6):
A) bmr enumeration, B) transferFromImageBitmap → read via inner,
C) createImageBitmap from confused canvas (+0x0 variant), D) re-getContext
identity (2d/bmr/webgl), E) toBlob + raw blob f64 scan, F) drawImage
cross-canvas + f64 scan. `bmr.canvas` access (old-FW SEGV channel per p635i
header) is OPT-IN: `?canvas=1` / launcher [f7 RISKY]; default run crash-safe.

## f7 v1 results 2026-12-18 (19 boots: 12 safe + 7 risky; details/fw1423_f7_20261218.log)

Probe: `probes/fw1423/f7-canvas-bmr.html` v1 (p635h port, F7- beacons).
**VERDICT: two deterministic SEGV channels confirmed on 14.23; C–F never ran.**

- **Risky boots (?canvas=1): SEGV at `bmr.canvas` access 7/7** — every boot
  died between `A-PROTO` and `A-CANVAS`. Confirms the p635i prior art on
  14.23: the bitmaprenderer context's internal canvas pointer is dangling.
- **Safe boots: SEGV after `B-TRANSFER transfer OK` 12/12** — the next
  statement `uafB.inner.getImageData(0,0,64,64)` kills the WebProcess (no
  B-PIX / no B-READ exception beacon = native SEGV, not a JS throw).
  `transferFromImageBitmap` frees/replaces the backing the dangling inner
  references — a second UAF with a controllable free path, but the read is
  synchronous (no reclaim window) and pixel backing is outside JS-reclaim
  zones. Crash documented; not a leak.
- `A-PROPS`: bmr exposes only `canvas:object, transferFromImageBitmap:function`
  (no enumerable pointer values). `A-PROTO`: constructor, canvas,
  transferFromImageBitmap.
- Phases C–F (createImageBitmap from confused canvas, re-getContext
  identity, toBlob scan, drawImage cross-canvas) NEVER RAN in v1 — B's
  crash killed the page each boot.

## f7 v2 (same file, reordered): B moved to LAST

Driver order now A → C → D → E → F → B(last). C–F get to run; B's SEGV
signature stays documented (a `B-END` beacon would mean the v1 crash
signature vanished — itself interesting). Route /f7 unchanged; no serve.py
restart needed, but FULLY close/reopen the guide (cache).

## f7 v2 results 2026-12-18 (details/fw1423_f7v2_20261218.log)

v2 (B moved last) — every boot then died INSIDE phase C: `C-START` fires,
then total silence (no C-BMP promise resolution, no exception beacons, no
D/E/F), 10/10 boots (~21:40:48–21:41:20, browser auto-reload cadence).
`createImageBitmap(confusedCanvas)` SEGVs/hangs the WebProcess — same
family as B's post-transfer getImageData: **ANY pixel readback of the
un-reclaimed confused canvas kills the process.** BMR-side crash channels
now: bmr.canvas (7/7), transfer+inner-read (12/12), CIB-from-confused
(10/10). Zero leaks on any of them.

## f7 v3 (same file): A → D → F → E default; C/B gated behind ?full=1

D (re-getContext identity: 2d/bmr/webgl, state sharing) and F (drawImage
cross-canvas + f64 scan) are sync/pixel-free-ish and run first; E (toBlob
+ blob f64 scan) async; FINAL beacon marks clean completion. C/B only via
`?full=1` (launcher [f7 FULL]). Route /f7 unchanged; no serve.py restart;
FULLY close/reopen the guide (cache).

## f7 v3 results 2026-12-18 (19 boots, details/fw1423_f7v3_20261218.log)

**D — re-getContext identity, 19/19 deterministic (STRUCTURAL FINDING):**
- `getContext('2d')` on the confused canvas → **null** (2d slot cleared by
  the outer bitmaprenderer call) — yet dangling `inner` stays functional
  and state-shared. The UAF structure is precisely: context removed from
  the canvas cache, JS wrapper + C++ backing left behind.
- `getContext('bitmaprenderer')` → same cached object (same_as_orig=true).
- `getContext('webgl')` → null.

**F = 4th SEGV channel, 19/19:** F-START then silence, no F-ERR (native
SEGV) — drawImage/fill path on the un-reclaimed confused canvas kills the
WebProcess (readback family with B and C). E never ran (same family —
toBlob readback — not worth another round).

BMR-side crash channels now: bmr.canvas (7/7), transfer+read (12/12),
CIB-from-confused (10/10), drawImage/fill (19/19). All crash, zero leaks.

## Next candidate: f8 — intermediate-object reclaim + pre-spray baseline read

Nobody has read the dangling context's fields BEFORE the same-type spray
reclaims the block. Two hypotheses:
1. A freed bmalloc block carries free-list metadata (heap pointers) — a
   pre-spray read of the right offsets could expose them directly.
2. A DIFFERENT object type (AB backing, strings, gradients, Path2D,
   FontFace) landing on the block reinterprets its pointer fields as
   readable doubles → pointer-like values through lineWidth/transform.
f8 = read-only probes per candidate batch (sentinel write → spray → read
back → f64hex + isPointerLike), fresh trigger per phase, beacons around
every batch so a SEGV pinpoints the killer. CRASH_CLASS HIGH.

## f8 results 2026-12-18 (13 boots, details/fw1423_f8_20261218.log)

**P0 baseline read = SEGV 13/13.** Every boot: START → P0-START → P0-PRE →
silence. `readFields(uaf0.inner)` immediately after trigger (before any
spray) faults natively. Structural meaning: the freed context block's
internal pointers (state stack, canvas ref) dangle at trigger time; any
getter dereferencing them SEGVs. The same-type spray REPAIRS the object
(re-initializes those pointers) — that is why the alias works at all, and
why the pre-spray free-list read is unreachable. P1–P6 never ran; their
read-based designs face the same deref gauntlet unless a candidate object
supplies valid pointers at the internal-pointer offsets.

## Next: f9 — p635f Phase A port (state-stack desync + underflow)

The last untested in-repo leak channel. Runs AFTER same-type reclaim (block
repaired → getters safe): 3 saves via alias, change values via inner, 3
restores via inner (expect saved values back), then restores PAST the stack
bottom (depths 1..5, per-depth beacons) — underflow pops adjacent heap
memory as GraphicsContextState; pointer-rich bytes would surface as
lineWidth/miterLimit/globalAlpha doubles (isPointerLike scan). Excludes
p635f Phase B's 100-deep-save crash channel. CRASH_CLASS MODERATE.

## f9 results 2026-12-18 (7 boots, 0 crashes; details/fw1423_f9_20261218.log)

Probe: `probes/fw1423/f9-canvas-statestack.html` (p635f-A port, F9- beacons).
**VERDICT: CLEAN 7/7 — state-stack channel DEAD on 14.23 (guarded).**

- Harness OK: `A-ALIAS` spray[9]/[11] 7/7; `A-TX-ALIAS` spray[19]/[20].
- `A-R1/R2/R3`: saved values (100/200/0.75) return correctly — stack shared.
- `A-UNDER1..5`: ALL read lw=4059000000000000(100.0) ml=4069000000000000(200.0)
  ga=3fe8000000000000(0.75) — identical top-of-stack values at every depth.
  The stack NEVER pops past its bottom: **restore() is underflow-guarded**
  (safe no-op). No OOB read, no adjacent-heap exposure.
- `A-TX-UNDER1..5`: identity matrices at every depth. `A-FINAL-TX`: identity.
- Zero PTR! hits. Confirms xref "stateStack OOB ruled dead" from a second angle.

## IN-REPO LEAK SEARCH NOW EXHAUSTED for CVE-2026-43720 on 14.23

Full tally (all evidence committed under details/):
- f4-E AB double-free reclaim: NEGATIVE (bmalloc zone mismatch)
- f5-A pixels CLEAN / f5-B shadow ALIASES-but-exact / f5-C gradient opaque,
  CID zeroed / f5-D toDataURL identical / f5-E double-UAF adjacent gap=1, no overlap
- f6-A adjacent bleed NONE / f6-B putImageData exact / f6-C measureText exact /
  f6-D path correct / f6-E lineDash exact / f6-F resize zeroed (11/11)
- f7 BMR side: 4 SEGV channels (bmr.canvas 7/7, transfer+read 12/12,
  CIB-from-confused 10/10, drawImage/fill 19/19), zero leaks; D identity:
  2d slot cleared→null, bmr cached, wrapper survives
- f8-P0 pre-spray baseline read: SEGV 13/13 (internal pointers dangle;
  same-type spray REPAIRS the object)
- f9 state-stack underflow: GUARDED no-op, clean 7/7

Remaining xref candidate: (c) Prolapse's leak technique (11.60–13.60).
Repo analysis is kernel-side only — external technique study required.

## External chain status (findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md + pastawithpesto docs/bugs/canvas-getcontext-uaf.md, fetched 2026-12-18)

- pastawithpesto's 14.10 chain doc claims the info leak = **V674 APNG overread
  ("1651 heap pointers via canvas getImageData")** — but the repo's own
  crossref grades it **[R] contested / not replicated**: same commit's
  CONFIRMED_VULNS/DEAD_ENDS/progress.json still say info_leak = blocker,
  10/10 paths dead; no probe/log/chunk-details ever published (issues
  #70/#75/#64 unanswered). Local negatives v674b/p595/p657 all used
  CONFORMING streams (correct CRCs, IEND present) → ptrs=0.
- **C5: the state-buffer→AB→lineDash forge chain (steps 4-9) is
  contradicted-by-evidence**: AB reclaim zero-inits stale bytes, ctx dtor
  nulls m_stateStack.m_buffer (forge-only, never leak), v599 state-buffer
  path dies at first read on 14.00, local p658 = 400 ABs / 25 size classes
  / zero marker matches after save()×64. NOT a viable 14.23 shortcut.
- **Decisive experiment pre-registered (crossref §APNG)**: two-arm probe —
  Arm 1 standalone NONCONFORMING truncation (DEFLATE cut mid-row / bad
  Adler-32 / bad fdAT CRC / missing IEND) with pointer-pattern groom +
  qword detector; Arm 2 APNG×UAF combo (decode malformed APNG onto the
  aliased canvas, read via getImageData + stale wrapper fields); controls
  valid-APNG + no-UAF. Success = ≥2 boots with heap-band qwords matching
  the groom pattern or repeating across boots modulo slide, absent in both
  controls. => Built as f10 (probes/fw1423/f10-apng-two-arm.html, /f10).
- Environment cross-checks vs 14.23 measurements: WebGL NOT AVAILABLE
  (= our f7 D-WEBGL null 19/19), 768B FastMalloc same-type-only reclaim
  (= f3/f4-E), IsoHeap/Gigacage OFF, DAZ on (f6 exact-value reads
  consistent), trigger spelling difference (their alpha-getter/bitmap-
  outer vs p553 desynchronized/2d-outer — both reach the window; our f3
  uses the alpha-getter form, confirmed 11/11).

## External source assessment: zecoxao prolapse gist (2026-12-18, user-provided)

Source: gist 80dff057233c1f203352ff8bf317294d "current (non working) prolapse
code" (updated 2026-11-15) — archived to
details/external/prolapse_gist_aio_lapse_exploit_20261115.c.

Assessment: aio_lapse_exploit.c is the KERNEL-side weaponization of the
SceAIO aio_multi_delete re-lookup double-free (syscall 662, m_aio_reqs2
0x58 -> 0x80 bucket, +0x40 notify lever -> arbitrary-free -> kernel R/W).
NOT applicable to the 14.23 WebKit info-leak blocker:
- Patched in 14.20 (the *state != saved_generation_id recheck kills the
  recycled-slot stage on >=14.20; console is 14.23 — lever dead on HW).
- No WebKit/Canvas/APNG content; its "infoleak" is a kernel .text pointer
  leak, marked [TUNE] (stages 4-5 empirical, "nobody lands it blind").
- Same AIO/lapse family already documented in-repo (phase16_kwrite 77a-f,
  phase29/32_aio_race, 11_LAPSE_PROLAPSE_IDENTIFICATION.md).
Conclusion: does not unblock the WebKit track. The decisive WebKit step
remains f10 (pre-registered APNG two-arm experiment).

## f10 results 2026-12-18 (4 boots, all complete; details/fw1423_f10_20261218.log)

Probe: `probes/fw1423/f10-apng-two-arm.html` — the crossref's PRE-REGISTERED
decisive experiment (two-arm APNG + control + groom-pattern detector).

- ALL arms × 4 boots: `groom=0 ptrs=0 oddPixels=0`. CTL control baseline
  holds (valid APNG clean).
- Decoder TOLERANCE finding: every nonconforming variant (trunc-IDAT,
  bad fdAT CRC + missing IEND, fcTL 64x64-vs-4x4 dim mismatch) LOADED 4x4 —
  WebKit's APNG/PNG decoder does not reject them and leaves no readback
  residue; it decodes frame 1 and moves on. No LOADERR anywhere.
- A2 combo: alias spray[7] deterministic 4/4; alias + dangling-inner pixels
  clean; wrapper fields exact sentinel — no decode-into-alias contamination.
- PRE-REGISTERED VERDICT: "leak-in-neither ⇒ V674 joins the dead list at the
  tested malformation classes." The contested external ASLR-defeat claim is
  actively falsified on 14.23 by the experiment designed to settle it.

## FINAL 14.23 WebKit status (end of f-series, 2026-12-18)

CONFIRMED: CVE-2026-43720 canvas UAF alive — constrained bidirectional R/W
(f3, 11/11), full crash-surface map (f7: 4 BMR-side SEGV channels; f8:
pre-reclaim reads SEGV; f9: state stack underflow-guarded), shadow-field
aliasing is 14.23-specific (f5-B), E-ADJACENT gap=1 deterministic (f5-E).

INFO LEAK: no demonstrated solution exists anywhere for 14.23:
- in-repo same-CVE channels exhausted (f4-E, f5-A..E, f6-A..F, f7, f8-P0, f9)
- external V674 APNG-overread: dead at tested malformation classes (f10,
  pre-registered criterion met)
- external kernel Prolapse gist (zecoxao): kernel-side AIO, patched 14.20
  (dead on 14.23), no WebKit content, infoleak itself [TUNE]/non-working

CONSEQUENCE: `exploit/firmware/offsets/14.23.js` + `calibration/14.23.js`
remain DO-NOT-RUN-NATIVE / uncalibrated. Offset derivation (wk_client_ap,
wk_ret, slots, gadgets) requires an info leak that no known technique —
repo or external, WebKit or kernel — currently provides on retail 14.23.
A future breakthrough would need either a new WebKit leak primitive or a
14.23-relevant kernel-side leak feeding the WebKit chain.

## Next candidate: f11 — cross-object / cross-size-class reclaim (open)

The "in-repo leak search exhausted" verdict above is scoped to the
SAME-TYPE Canvas2D reclaim family plus one foreign size with one free path
(f4-E: ArrayBuffer(768), width=0/removeChild/GC-pressure). Untested and
cheap to test with the proven repair-first safety model (f8: same-type
spray re-initializes the dangling internal pointers, making stale-wrapper
reads crash-safe):

- Foreign sizes other than 768 around the plausible context-block class
  (256–2048 sweep).
- Foreign types with pointer-bearing headers: JSC strings, Path2D,
  ImageData backings (WebKit-zone allocation — tests the bmalloc
  zone-mismatch theory from the other direction).
- Late reads: repair → free the alias carrier → foreign spray → read again
  through the stale wrapper (the window f8's pre-spray SEGV could not reach).

Probe: `probes/fw1423/f11-cross-object-reclaim.html` (routes `/f11`,
`?phase=A|B|C|D`, beacons `F11-`, verdict `LEAK|CLEAN`). Pre-registered
success criterion: ≥1 `F11-PTR!` hit whose hex repeats across boots modulo
a constant slide, absent in the fill-pattern control bytes (1.75/2.5).
Negative result extends the exhaustion claim from "same-CVE same-type" to
"cross-type within this CVE", which is a materially stronger statement.
