# PS5 14.23 — WebKit research extract

![firmware](https://img.shields.io/badge/firmware-14.23-1a7f37)
![platform](https://img.shields.io/badge/platform-retail%20PS5-003791)
![primitive](https://img.shields.io/badge/primitive-bidi%20R%2FW-8250df)
![infoleak](https://img.shields.io/badge/info%20leak-exhausted%20(negative)-d1242f)
![probes](https://img.shields.io/badge/probes-f1--f10-bc4c00)
![evidence](https://img.shields.io/badge/evidence-12%20beacon%20logs-57606a)

> **TL;DR** — On retail FW 14.23 the Canvas2D UAF **CVE-2026-43720 is alive** and yields a
> confirmed **constrained bidirectional R/W** primitive (f3, 11/11 boots). The FontFace UAF
> entry is **patched** (f1, ~20 boots, no leak). The **info leak is exhausted**: every
> in-repo channel is closed or guarded (f4–f9), and the pre-registered two-arm APNG
> experiment (f10) falsifies the contested external V674 overread claim at the tested
> malformation classes (4/4 boots clean, control holds). Consequently the 14.23 offset
> table and heap calibration ship **gated, DO-NOT-RUN-NATIVE** until a leak primitive exists.

---

<!-- RESEARCH_PROGRESS:START -->
## Research progress

[![14.23 evidence-weighted milestone estimate: 66/100](findings/images/research_progress.svg)](findings/progress.json)

**66/100 (~66%) on a subjective, evidence-weighted milestone rubric.** The WebKit-track characterization is complete and evidence-committed (entry verdicts, confirmed constrained bidi R/W primitive, full crash map). The chain is gated at the info-leak milestone: every in-repo channel is closed or guarded and the pre-registered APNG experiment falsifies the external V674 claim on 14.23, so offsets/calibration ship DO-NOT-RUN-NATIVE.

| Milestone | Points earned / weight |
|---|---:|
| 14.23 research environment (retail console + hijack loop) | 10/10 |
| Probe tooling and captured evidence | 10/10 |
| Entry-vector characterization | 15/15 |
| Userland R/W primitive (CVE-2026-43720) | 15/15 |
| Crash-surface mapping | 10/10 |
| Userland info-leak primitive | 6/20 |
| Offset derivation (wk_* table) | 0/10 |
| Heap-geometry calibration | 0/5 |
| Weaponized chain (addrof -> ARW -> kernel) | 0/5 |

Audited 2026-12-19. [Machine-readable rubric](findings/progress.json) · [Verdicts](findings/FW1423_CANVAS_RW_CONFIRMED_2026-12-18.md)

**Honesty note:** This is a self-assessed research milestone, not a probability of success. The confirmed primitive is userland-only and constrained; no addrof, info leak, or kernel primitive is demonstrated on retail 14.23. 14.00/14.10 artifacts do not by themselves establish 14.23 exploitability.
<!-- RESEARCH_PROGRESS:END -->

## What this is

A **self-contained 14.23-only extract** of the fw1423 track from
[ZigZagBoi1/V14.00-v14.23-Research](https://github.com/ZigZagBoi1/V14.00-v14.23-Research),
contribution opened as [PR #382](https://github.com/ZigZagBoi1/V14.00-v14.23-Research/pull/382).
Everything needed to reproduce the 14.23 probe loop on a retail console — probes, verdicts,
raw beacon evidence, and the DNS-hijack harness — and nothing else. Single commit, no shared
history with the full repo.

**Method:** no 14.23 NKWebKit binary was available, so every value here is **measured live**
on a retail 14.23 PS5 through the User's Guide WebView, or beacons an honest negative.
Nothing is assumed, nothing is copied from other firmware without a probe proving it.

## Results at a glance

| Question | Answer | Evidence |
|---|---|---|
| Is CVE-2026-43720 (canvas UAF) alive on 14.23? | **YES** — constrained bidi R/W | f3, 11/11 rounds, 0 crashes |
| Is the FontFace UAF entry alive? | **NO** — patched (matches upstream "14.20+ patched") | f1 + chain track, ~28 boots, `NOLEAK` / `WINNER_MISS` |
| Can we leak heap pointers via the UAF? | **NO** — all channels closed/guarded | f4–f9 (every channel), f10 (external claim) |
| Is the external V674 "APNG overread" leak real? | **NO** at tested malformation classes — pre-registered experiment, clean | f10, 4/4 boots, control baseline holds |
| Does the kernel route help? | **NO** — Prolapse-family AIO double-free patched in 14.20; kernel-side only | archived gist + assessment |
| Are offsets / calibration usable? | **NO** — `DO-NOT-RUN-NATIVE`, `calibrated: false`, zeros | `exploit/firmware/*/14.23.js` |

## The confirmed primitive (f3)

- **Trigger:** alpha-getter inner `2d` context + outer `getContext('bitmaprenderer', opts)`
  reentrancy (CVE-2026-43720 family; p553's desynchronized/2d-outer spelling also reaches it)
- **Reclaim:** same-type Canvas2D spray (80–300 contexts); alias index varies per boot
  (f10 observed deterministic `spray[7]` for its layout)
- **Bidirectional-aliased channels:** transform matrix a–f, `lineWidth`, `miterLimit`,
  `globalAlpha`, `lineDashOffset`, + 8 string channels; `inner.canvas === sprayCanvas`;
  pixel buffers shared; double-UAF → adjacent `spray[N]`/`spray[N+1]`
- **14.23-specific (f5, 5/5):** shadow fields `shadowBlur`/`shadowOffsetX/Y` **DO alias** —
  contradicts 14.00/14.10 prior art; E-ADJACENT gap = 1 every boot
- **Identity (f7, 19/19):** post-trigger `getContext('2d')` → `null` (2d slot cleared);
  BMR cache reports `same_as_orig = true`

## Crash map (measured, deterministic)

| Surface | Result | Probe |
|---|---|---|
| `bmr.canvas`, transfer + `getImageData`, `createImageBitmap`-on-confused, `drawImage`/`fill` | 4× SEGV channels (19/19, 12/12, 10/10) | f7 v1–v3 |
| Pre-reclaim reads of the dangling context | SEGV 13/13 — internal pointers dangle; same-type spray **repairs** the object | f8 |
| State-stack underflow pops | **Guarded** 7/7 — returns top-of-stack, no OOB | f9 |
| Renderer SEGV behavior | guide WebView auto-reloads ~1.5 s later (one run → multiple boots) | all |

## Info leak: exhausted negative

- **f4** double-free → AB reclaim: NEGATIVE 6/6 (zero-init); offset map POSITIVE; shadow quirk found
- **f5** pixels / shadow / gradient / `toDataURL` / double-UAF: no leak (shadow aliasing is a write channel, not a read)
- **f6** all six same-type channels (adjacent bleed, `putImageData`, `measureText`, path, `lineDash`, resize): CLEAN 11/11
- **f7/f8** BMR-side + pre-reclaim readbacks: SEGV, never data
- **f9** state-stack underflow: guarded
- **f10** — the **pre-registered decisive experiment** from
  [`findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md`](findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md):
  standalone nonconforming truncation (trunc-IDAT / bad-CRC+no-IEND / fcTL-dim-mismatch) +
  APNG×UAF combo + valid control + `0x11..0x88` groom-pattern detector.
  **4/4 boots: every scan `groom=0 ptrs=0 oddPixels=0`; decoder is tolerant (all malformed
  variants LOADED, no residue); control holds.** Per the pre-registered criterion, the V674
  claim joins the dead list at the tested malformation classes.

## Probe suite

| Probe | Focus | 14.23 verdict |
|---|---|---|
| `f1` | FontFace entry + ELF-magic/oracle walk | `NOLEAK` ~20 boots → **entry patched** |
| `f2` | vtable slots + `.text` gadget recon | dormant (needs f1 RVA; entry patched) |
| `f3` | canvas UAF discriminator | **`RW_CONFIRMED` 11/11** ← the primitive |
| `f4` | double-free / AB reclaim | AB NEGATIVE 6/6; offset map POSITIVE |
| `f5` | info-leak I | no leak; shadow aliasing 5/5 (14.23-specific) |
| `f6` | info-leak II (6 channels) | CLEAN 11/11 |
| `f7` | BMR-side readbacks | 4× SEGV channels; identity map 19/19 |
| `f8` | pre-spray baseline reads | SEGV 13/13 (spray repairs) |
| `f9` | state-stack underflow | GUARDED 7/7 |
| `f10` | APNG two-arm (V674 test) | CLEAN 4/4; control holds |
| `p635` / `p629` | upstream embeds (reentry / offset map) | prior-art reference |

Color code in the launcher: **green** = safe, **amber** = crash-adjacent, **red** = SEGV-heavy
(run gated/last).

## Reproduce (retail PS5 + PC on one LAN)

```
┌──────────────────────── PC ────────────────────────┐     ┌───────────── PS5 (retail 14.23) ─────────────┐
│  dns_hijack.py :53   ── DNS ──────────────────────▶ │     │  User's Guide WebView                        │
│  serve.py :443  (HTTPS + beacon capture)           │◀──── │  manuals.playstation.net → launcher.html     │
│  beacon_logs/capture-*.jsonl  ◀── beacons ─────────┼───── │  probes f1…f10  (SEGV → auto-reload ~1.5 s)  │
└────────────────────────────────────────────────────┘     └───────────────────────────────────────────────┘
```

1. **Console DNS → PC.** Settings → Network → Set Up Internet Connection → **Custom** →
   manual DNS, Primary = your PC's LAN IP. Allow Python through Windows Firewall.
2. **Terminal 1** — DNS hijack (DNS only, port 53):
   `python tools/browser_runner/dns_hijack.py --ip <PC_LAN_IP>`
   *(Never the old `dns_server.py` — it blocks Sony login domains → "Can't connect to the internet.")*
3. **Terminal 2** — HTTPS server: `python tools/browser_runner/serve.py --port 443`
   (uses the bundled `server.crt`/`server.key`; restart after any route edit).
4. **Console** — open `https://manuals.playstation.net/document/en/ps5/`. The guide
   **caches aggressively**: fully close/reopen per iteration.
5. **Run** — go to `/launcher.html`, tap a probe. Every probe beacons to the server;
   logs land in `tools/browser_runner/beacon_logs/`. **Attach the log when you post results.**

Console UA: `Mozilla/5.0 (PlayStation; PlayStation 5/14.23) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15`

## Layout

| Path | Contents |
|---|---|
| `probes/fw1423/` | f1–f10 + suite README (experiments, beacon glossaries) |
| `probes/phase13_webkit/` | `p635` / `p629` — the upstream embeds the f-series ports from |
| `findings/FW1423_*.md` | **start here** — verdicts + final 14.23 status |
| `findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md` | external-claim grading + pre-registered experiments |
| `findings/PROLAPSE_CANVAS_UAF.md` | CVE-2026-43720 primitive lineage |
| `details/fw1423_*.log` | 12 beacon-capture logs — the evidence |
| `details/external/` | archived zecoxao prolapse gist + assessment |
| `exploit/firmware/{offsets,calibration}/14.23.js` | gated scaffolds — `DO-NOT-RUN-NATIVE` |
| `tools/browser_runner/` | the loop: `serve.py`, `capture.py`, `dns_hijack.py`, certs, launcher |

## Scope & honesty

This extract is **not** a working chain. It is a confirmed primitive + a complete,
measured map of what 14.23 does and does not allow: no addrof, no info leak, no kernel
primitive, calibrated offsets zeroed. A future breakthrough needs either a new WebKit leak
primitive or a 14.23-relevant kernel-side leak feeding the canvas channel. Everything above
is reproducible from the probes + logs; claims without a committed beacon log do not exist here.

## Support

If this research saves you time or you want the 14.23 track to keep moving,
ko-fi me a coffee:

[![Ko-Fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/mikepinku)

<https://ko-fi.com/mikepinku> — donations fund console time, probe hardware, and the
Discord research server. Non-commercial: the work itself stays free and openly documented.

## Community

Live member count (pulled from the server widget API) and invite:

[![Discord](https://img.shields.io/discord/1583927084873687312.svg?label=Discord&logo=discord&color=5865F2)](https://discord.com/invite/rMPv95kf)

<https://discord.com/invite/rMPv95kf> — probe runs, verdict discussion, and status updates.

Live widget below. Note: GitHub's markdown sanitizer strips `<iframe>` tags, so the badge
above is the GitHub-visible form; the widget renders on viewers that allow raw HTML
(local previews, Pages-style hosts).

<iframe src="https://discord.com/widget?id=1583927084873687312&theme=dark" width="350" height="500" allowtransparency="true" frameborder="0" sandbox="allow-popups allow-popups-to-escape-sandbox allow-same-origin allow-scripts"></iframe>

## Links & attribution

- Upstream: <https://github.com/ZigZagBoi1/V14.00-v14.23-Research> · this work: [PR #382](https://github.com/ZigZagBoi1/V14.00-v14.23-Research/pull/382)
- pastawithpesto 14.10 chain (V674 — falsified on 14.23 by f10): <https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research>
- zecoxao prolapse gist (kernel AIO, patched 14.20): <https://gist.github.com/zecoxao/80dff057233c1f203352ff8bf317294d>

**License:** derivative of the upstream repository — © 2026 Marwan Mohamed (@ZiggyVall),
[CC BY-NC 4.0](LICENSE). Non-commercial use only; keep attribution.