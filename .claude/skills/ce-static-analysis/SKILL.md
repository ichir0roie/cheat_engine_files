---
name: ce-static-analysis
description: Use when hunting a game behavior for a Cheat Engine table (e.g. remove reload time, infinite ammo, cooldowns) - find it by disassembling the code around an existing injection point in the running game instead of repeated live memory scans. Produces an AOB-injection .CT.
---

# CE static code analysis workflow

Live "fire / pause / rescan" loops are slow and annoying for the user, and register edits at a breakpoint can crash the game. Read the code instead. Everything below is read-only against the game process.

## Procedure

1. **Start from a known address.** Usually an existing `.CT` in the repo has an `AceCombat8.exe+RVA` injection point (see its `ORIGINAL CODE` comment block). If there is none, ask the user to find one thing in CE ("Find out what writes to this address" on the ammo/health value) and give you the instruction address.
2. **Confirm the process and base.** The PID changes on every game restart; the script resolves it by exe name.
   `python ce_static.py base <Game.exe>`
3. **Disassemble the surrounding function** (about 0x800 bytes around the injection point, then widen):
   `python ce_static.py dis <Game.exe> <rva> <size>`
   Read it for: the object pointer (`rbx`, `rcx`), array strides (`shl reg,7` = 0x80 stride), the field offsets written next to the one you know, `comiss/ucomiss/cmp` checks that decide "ready/allowed".
4. **Read constants** referenced via `[rip+disp]` (target = next instruction address + disp):
   `python ce_static.py const <Game.exe> <rva> 4`
5. **Find other users of the same fields** with a byte regex over the module, e.g. a `shl r,7` followed within 24 bytes by an SSE op with disp8 `0x6c`:
   `python ce_static.py re <Game.exe> "[\x48\x49\x4c\x4d]\xc1[\xe0-\xe7]\x07.{0,24}?(?:\xf3)?\x0f[\x10\x11\x58\x5c\x59\x5e\x2e\x2f].{2}\x6c"`
   Disassemble each hit; the update/reset/ready-check functions usually sit within a few hundred KB of each other.
6. **Decide the smallest patch** from the semantics you read (e.g. write the "ready" value instead of the "start timer" value). Prefer changing the value written at the source over NOPing branches.
7. **Make the signature unique**: build an AOB of the instruction plus the next 2-3 instructions and verify exactly one hit:
   `python ce_static.py aob <Game.exe> "F3 0F 11 44 10 6C 84 C9 74 0A"`
8. **Write the CT as a new file** in the repo root (do not overwrite a `.CT` the user has open in CE). Use `aobscanmodule` + `alloc` + `registersymbol`, and in `[DISABLE]` restore the original bytes with `db`. Keep the original-code comment block. Check which registers are safe to clobber (volatile ones with no later use) and that jump-back length matches the overwritten bytes (5-byte `jmp` + `nop` padding).
9. Tell the user it is untested until they confirm in game; give them the Merge-table steps (File > Merge table).

## Gotchas

- Run with plain `python`, **not** `python -I` (isolated mode hides `pip install --user capstone`). Install with `python -m pip install --user capstone` if missing (ask first).
- If a CT hook is currently enabled, the patched address shows `jmp` in `dis` and `aob` finds 0 hits there. Have the user disable the hook (or search for the post-patch bytes) before verifying signatures or reading the original code.
- Never name a script `dis.py` (shadows the stdlib `dis` and breaks capstone's import).
- Module base is usually `0x140000000` but verify with `base`; reads at a stale PID return 0 bytes.
- Do not suggest editing registers at a CE breakpoint to "test"; it crashed Ace Combat 8. Use an AA script instead.
- The user's register readings may not match the static code (a "580.249" xmm0 reading contradicted code that only produced 0/-1/-2). Trust the disassembly and design the patch so it does not depend on such a reading.

## Worked example: Ace Combat 8 no-reload

See `AceCombat8_NoReload.CT` in the repo root. Weapon slots have stride 0x80: `+0x68` reload duration, `+0x6C` progress. The fire routine at `AceCombat8.exe+7F849A9` stores 0.0 to `+0x6C` to start the reload; the hook stores `+0x68` instead when the value is 0.0, so the slot is ready at once (ready check: `comiss [+0x68],[+0x6C]; jbe`). Confirmed working in game.
