# HookMap

A standalone tool that scans a running Skyrim SE (1.5.97), AE (1.6.x) or VR (1.4.15) and shows which SKSE DLLs hook what, and where they collide: overwritten hooks, shared hooks, crash-handler stacking, version mismatches and overlay hooks. It produces a ranked HTML report, a JSON export, and can diff two scans.

With the game closed, it checks instead whether SKSE will load each of your plugin DLLs, so you can catch outdated DLLs before launching.

HookMap only **reads** the game's memory. It is not an SKSE plugin and installs nothing into the game.

Download: Nexus Mods (link coming soon)

## Using it

1. Start Skyrim and load a save.
2. Run `HookMap.exe`. It asks whether to make the report shareable (removes your user name, PC name and folder paths).
3. The report opens in your browser. Start with **Conflicts, ranked**.

### SKSE plugin check (game not running)

Run `HookMap.exe` while Skyrim is closed (or run `HookMap.exe --check-dlls`). HookMap finds your MO2 instance and active profile, works out which copy of every `Data\SKSE\Plugins` DLL the game would see, and applies SKSE's own load rules to each one:

- version data present and valid (an SE 1.5.97-only DLL on AE, an AE-only DLL on SE)
- the Address Library file for your game version is installed
- the Skyrim 1.7 Address Library rule: SKSE 2.3.1 refuses Address Library DLLs built before 26 May 2025 without the new-format flag ("must be recompiled for new address library")
- the post-1.6.629 layout flag, the game versions the DLL lists, and the SKSE version it needs
- SKSE itself is installed for your exact game version (Steam or GOG)
- what `skse64.log` from your last launch says: a plugin SKSE refused, one that never finished loading, or one that logged an error while it started (for example "Failed to open REL/Id.h (223)"). Only used when the log is from the same game version and the DLL hasn't changed since.

It also shows which mods ship the same DLL and which copy wins. Without MO2 it checks the game's Data folder; use `--game "<Skyrim folder>"` or `--mo2 "<MO2 folder>"` if detection picks the wrong one.

### SKSE-Bridge (legacy plugin host)

[SKSE-Bridge](https://www.nexusmods.com/skyrimspecialedition/mods/198900) loads old SKSE plugins that SKSE itself refuses on Skyrim 1.7: you put them in `Data\SKSE\Plugins\Legacy`, SKSE loads `SKSE-Bridge.dll`, and SKSE-Bridge loads those DLLs and translates their Address Library IDs. HookMap knows this:

- Running game: DLLs loaded from the Legacy folder are marked **via SKSE-Bridge** instead of "version mismatch", and one finding lists every DLL SKSE-Bridge hosted this session with its result from `SKSE-Bridge.log`: loaded (IDs translated or not), failed, skipped, game-code patches SKSE-Bridge refused, classes whose game vtable changed in 1.7.99.
- Plugin check (game closed): DLLs in the Legacy folder are listed as `Legacy\<name>` with the last run's result from `SKSE-Bridge.log`, and are flagged when nothing will load them (SKSE-Bridge missing, not in `plugins=` in `LegacyHost.ini`, `dry_run=1`) or when a second copy sits in `SKSE\Plugins` too. DLLs SKSE refuses for the Address Library format get a hint to move them into the Legacy folder.

Compare two scans:

```
HookMap.exe --diff HookMap_old.json HookMap_new.json
```

Rebuild the HTML from a saved report:

```
HookMap.exe --render HookMap_old.json
```

Run `HookMap.exe --help` for all options.

### Danger levels

The top of the report rates four process-wide risks green / yellow / red. The overall rating is the worst of the four, not an average.

- **Hook collisions**: red for any clobbered or high conflict, yellow for medium.
- **Near memory (trampolines)**: free address space within 2 GB of the game exe, where every hook trampoline has to live. Rated on the largest free block, because fragmentation is what makes a plugin fail to get its trampoline.
- **TLS slots**: `TlsAlloc` slots used out of 1088, read exactly from the game process. Shared by the game, Windows, overlays and every DLL.
- **Static CRT (FLS slots)**: DLLs built with the static CRT each use about 2 Fiber Local Storage slots. The limit is 4080 on Windows 10 1903 and later (128 before), so on current Windows this is informational.

### allowlist.txt

DLLs that patch heavily by design (SKSE, Engine Fixes, overlays…). Findings that only involve allowlisted DLLs are marked *expected* and ranked lower. One DLL name per line, wildcards allowed, optional note after `|`.

## How it works

- Compares each module's code (and the game's vtables) in memory against the file on disk, with relocations applied.
- The Steam SkyrimSE.exe / SkyrimVR.exe is DRM-encrypted on disk; HookMap decrypts it in memory to get a clean copy (nothing is written). If that fails it falls back to finding calls/jumps that lead into DLLs, or you can pass `--clean-exe` with an unencrypted copy.
- Follows each redirected call/jump/pointer through trampolines and thunks to the DLL that owns it.
- Byte patches are attributed by finding the patch bytes in a DLL's data.
- Chain analysis: checks whether a hook's owner calls the original, or chains to another hook through its trampoline.
- An "overwrote" or "overlap" verdict needs site-specific evidence: the earlier hook's trampoline, holding that site's original bytes and jumping back to it, stored by that DLL but no longer reached. A DLL that merely holds the original function's address is listed as a reference, never as a victim.
- Decodes the instructions each code patch touches, as they are in the file and as they are now (Zydis), and shows each patch's address, length and destination.
- Labels every finding by kind: overwritten hook, overlapping patches, chained hook, nearby patches (compatibility unverified), same function, and so on. Nearby patches and exception-API imports are informational, not conflicts.
- Reads each SKSE plugin's version data and judges it with the same rules SKSE 2.3.1 uses, the PE headers (Rich header, imports, debug info), `skse64.log` and, when SKSE-Bridge is installed, `LegacyHost.ini` and `SKSE-Bridge.log`.
- Names locations via Address Library IDs (SE `.bin`, AE `.bin` or VR `.csv`, matching the running game) and, if `CommonLibSSEPath_NG` is set, names harvested from CommonLibSSE-NG sources.

## Building

Requirements: Visual Studio 2022 (C++ workload), CMake 3.21+, Ninja, Git. The first configure downloads [Zydis](https://github.com/zyantific/zydis) (MIT), the disassembler HookMap uses, so it needs an internet connection once.

From a Developer Command Prompt:

```
cmake --preset release
```
```
cmake --build --preset release
```

Output: `build\release\HookMap.exe` and `allowlist.txt`.

## License

MIT — see [LICENSE](LICENSE).
