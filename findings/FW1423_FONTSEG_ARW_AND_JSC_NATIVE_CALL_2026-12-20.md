# FW 14.23 — `CSSSegmentedFontFace::fontRanges()` ARW + JSC native-call primitive (2026-12-19)

Status: **measured on retail PS5 14.23** (`[M]` for beacon results; `[S]` for
WebKit source/layout claims; `[I]` for open hypotheses). This is a **different
bug** from the FontFace carrier/`CAL_ADD` entry tested by f1, so it does not
by itself refute f1's negative entry verdict; it does show that a FontFace-family
UAF is still reachable on 14.23.

Upstream contribution with the full write-ups, exploit kit, and sanitized
beacon excerpts: **ZigZagBoi1/V14.00-v14.23-Research PR #404**.

## 1. WebProcess arbitrary R/W (FontSeg reentrancy UAF)

- Root cause: `CSSSegmentedFontFace::fontRanges()` reentrancy use-after-free
  (upstream fix `425cd4e565` is absent from Sony's WebKit-1400 source).
  `fontRanges()` takes a reference into `m_cache`'s bucket array and calls
  `CSSFontAccessor::font()`. With `local(Arial)`, a `FontFace.prototype.then`
  getter re-enters at different percent font sizes; the nested request rehashes
  `m_cache` and frees the bucket array. The outer frame then writes 16-byte
  `Range {from, to, accessor}` records through the dangling `FontRanges&`.
- Stage 0 (`ArrayBuffer(848)` spray) leaks a known ArrayBuffer backing-store
  base and a fresh `CSSFontAccessor*`.
- Stage 1 (`String` spray) reclaims the 848-byte bucket with an 844-byte
  `StringImpl` and leaks the string cell address.
- Stage 2 (empty-ranges face) makes `appendFont()` write
  `{from: 0, to: 0x7FFFFFFF, accessor}` over the `StringImpl` header, producing
  a `hitStr` with `length = 0x7fffffff` and data pointer `accessor2`. An inline
  marker written at the stage-0 buffer gives a bounded linear-read window.
- Stage 3 corrupts a `Uint8Array` lens (vector/length/mode fields) and then a
  second view above `p3` to get byte-level arbitrary read/write in the
  WebProcess.

Measured proof (`[M]`, `details/fw1423_fontseg_arw_jsc_20261219.log`):

```
FONTSEG_S3_META    obj=00332d68:00000010|len=4785070309114112|bo=68723622912|p3=003f4400:00000010
FONTSEG_S3_PICKB   src=pregroom5|ptr=011f4b50:00000010|delta=14681936
FONTSEG_S3_ARW     iVec2=14681952|before=0|after=90|marker0=82
FONTSEG_S2_RESULT  ok=1|arw_probe=1|lens=00332d68:00000010|p3=003f4400:00000010|B=011f4b50:00000010
```

`before=0`, `after=90` (`0x5a`) after writing through the corrupted view at the
stage-0 base reads back through the original JS view; `marker0=82` (`0x52`) is
the marker at that base.

## 2. JSC arbitrary native entry call

After ARW, the payload leaks `Math.sin` and `Math.cos` cell addresses and
corrupts `NativeExecutable::m_function` (`JSFunction+0x18 -> NativeExecutable`,
`m_function` at `NativeExecutable+0x28`).

- `Math.cos.m_function = Math.sin.m_function` makes `Math.cos(0)` return `0`
  instead of `1`; restoring returns `1`.
- `Math.cos.m_function = GOT[14] getpid` survives and returns cleanly.

Measured controls (`[M]`):

```
KRECON_JSC_SWAP_PRE   sinNx=007062a0|cosNx=00705d50|sinMf=2874b8a8|cosMf=2874b828|pre=1
KRECON_JSC_SWAP_POST  pre=1|post=0|ok=1
KRECON_JSC_SWAP_RESTORE val=1|ok=1
KRECON_JSC_PID_PRE    target=2e72b890:00000008|old=2874b828:00000008
KRECON_JSC_PID_POST   surv=1
KRECON_JSC_PID_RESTORE old=2874b828:00000008
```

### Host-call trampoline finding (`[S]` + live `[M]` layout)

Host `Math.*` functions are `JSFunction`s with a host `NativeExecutable`; the
call path is LLInt `nativeCallTrampoline` (`LowLevelInterpreter64.asm`), not
`LLIntSlowPaths.cpp` `handleHostCall`. The trampoline:

1. loads `JSFunction::m_executableOrRareData` (`jf+0x18`) and the target
   `NativeExecutable::m_function` (`+0x28`);
2. loads `JSFunction::m_scope` (`jf+0x10`) into **rdi**;
3. loads `JSGlobalObject::m_vm` from **`m_scope+0x38`** and stores
   `VM::topCallFrame`;
4. calls the target with `(rdi = m_scope, rsi = CallFrame*)`;
5. **after** the call reloads `m_scope` and `m_scope+0x38` to check
   `VM::m_exception`.

Live 14.23 `JSGlobalObject` layout from a read-only go dump (`[M]`):
`+0x00` JSCell header, `+0x08` butterfly, `+0x10` m_next, `+0x18` m_symbolTable,
`+0x20` m_variables.m_size, `+0x28` m_variables segments, `+0x30` segments
size/cap, **`+0x38` m_vm** (observed `0x10_00200000`), `+0x40` m_globalThis.

Structure heap discovery also works from the GO dump: 128 MB-aligned base
`0x10_08000000` (18 raw Structure* pointers), `hostFunctionStructure` at
`base + 0x5b40` (`StructureID` is the low 32 bits of the cell header, masked to
`0x7ffffff`), and `Structure->m_globalObject` at offset **`+0x28`**.

### Pivot open issue

`setjmp` cannot return through this trampoline when its argument is the
`m_scope` fake global object: `setjmp` writes its jmp_buf at rdi, clobbering
`+0x38` with saved R15 (LLInt's `notCellMaskRegister` constant); the trampoline's
post-call `m_vm` reload then crashes. `longjmp` never returns, so a `m_scope`
redirect to a scratch buffer with valid VM at `+0x38` remains a candidate pivot,
but the real 14.23 `jmp_buf` layout/pointer-mangling and safe post-pivot park
need to be verified. Details and next tests are in the upstream finding
`findings/JSC_NATIVECALL_14_23_FINDINGS_2026-12-19.md`.

## Scope

- Proven: WebProcess userland arbitrary read/write and an arbitrary native entry
  call (`[M]`).
- Not done: kernel R/W, sandbox escape, ELF loader, debug settings, persistence,
  or a controlled syscall/ROP chain.
- The 14.23 `exploit/firmware/{offsets,calibration}/14.23.js` placeholder files
  were **not** validated by this work and are not included in the upstream PR.
- This file's evidence is a sanitized subset; raw captures contain LAN/session
  metadata and stay local in the upstream kit.
