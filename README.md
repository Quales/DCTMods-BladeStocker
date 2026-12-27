# BladeStocker

A DCTModKit mod for DataCenter Tycoon. Lets you fill a mainframe's empty blade bays with real,
correctly-typed blades without using the "faulty blade" auto-repair flow or bot animations.

Built and tested against game version **1.0.3** (see `mod.json`'s `game_version` - informational
only, not enforced by DCTModKit). The native DLL hardcodes addresses and struct offsets
reverse-engineered from that exact build; a game update can shift them, so mint_clone sanity-checks
the record layout before writing anything and refuses cleanly (toast + log) instead of corrupting
a blade if a mismatch is detected.

## Usage

- **HOME** (Copy): aim at a mainframe that already has at least one correctly-typed blade in a bay.
  Remembers that blade as the reference, and its build cost.
- **INS** (Paste): aim at a mainframe with empty bays. Mints a brand-new clone of the reference
  blade for every empty bay, checks you can afford the total cost (same Hardware category as a
  normal workbench build), and charges it through the game's own finance system.

A toast in the game's notification corner confirms each Copy and Paste, including cost.

Minting a fresh blade per bay (via the game's own blade-creation and stat-copy functions) rather
than borrowing an existing shelf spare is deliberate: borrowing left the Hub's own shelf/magazine
stock tracking unaware the blade had been moved, so the same blade ended up referenced in two
places at once. Minting avoids that entirely.

BladeStocker also ships a DCTModKit tweak (`tweaks/blade-cap.json`) that raises the game's global
blade limit (`DCTBladeSettings.MaxBlades`) from its default 1000 to 10000, since heavy minting
hits that ceiling quickly - past it, Paste fails with "mint failed" for every remaining bay.

## Installing

From the [latest release](../../releases/latest), grab `BladeStocker.zip` and extract it straight
into your `DCTMods/` folder - it already contains the right layout:

```
DCTMods/BladeStocker/
  dll/DumpRepair.dll
  main.lua
  mod.json
  tweaks/blade-cap.json
```

(The release also has `DumpRepair.dll` on its own, for updating just the DLL in an existing
install.)

## Building the DLL manually

Requires the Visual Studio C++ Build Tools (x64) - the "Desktop development with C++" workload,
or just the "MSVC v143 - VS 2022 C++ x64/x86 build tools" + "Windows SDK" components.

```powershell
./src/build.ps1
```

This compiles `src/DumpRepair.cpp` with `cl.exe` and writes `dll/DumpRepair.dll`. The DLL must be
rebuilt whenever `DumpRepair.cpp` changes, but the game only needs a full restart (not a rebuild)
after editing `main.lua`, since mods load once at startup.

CI builds the DLL on every push via the same script (see `.github/workflows/build.yml`) and
publishes it as a release asset whenever a `v*` tag is pushed.

## License

All rights reserved - see [LICENSE](LICENSE).
