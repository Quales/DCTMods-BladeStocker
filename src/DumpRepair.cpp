// BladeStocker Phase 1: read-only diagnostic DLL.
//
// Reverse-engineering AITycoon-Win64-Shipping.exe (Ghidra) found that UDCTRepairComponent keeps the REAL
// per-bay repair/job state in a plain C++ array at offset 0x128 (count at 0x130, capacity at 0x134), one
// 0x14-byte (20-byte) entry per bay. This is NOT the same thing as the UPROPERTY-reflected "BladeRepair.State"
// struct UE4SS/Lua can see - it's ordinary C++ memory with no UPROPERTY, so Lua has no visibility into it at all.
//
// This DLL does nothing but read that memory and hand the raw bytes back to Lua as hex, so we can compare it
// against a REAL blade failure's reflected BladeRepair.State at the same moment and work out what the 5
// int32 fields in each 20-byte entry actually mean - before writing anything.
//
// Native addresses are converted from the Ghidra-reported address by subtracting the PE's ImageBase
// (confirmed via the file's own PE header: 0x140000000, the ordinary default) and adding the live module
// base (GetModuleHandleW(nullptr)), since RVAs stay fixed regardless of where ASLR loads the module.
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#define DCT_EXPORT extern "C" __declspec(dllexport)

namespace {

bool readable(const void* p, size_t n) {
  if (!p) return false;
  MEMORY_BASIC_INFORMATION mbi{};
  if (!VirtualQuery(p, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) return false;
  if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
  uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
  return reinterpret_cast<uintptr_t>(p) + n <= regionEnd;
}

const char* answer(std::string s) {
  static std::string out;
  out = std::move(s);
  return out.c_str();
}

void append_hex(std::string& out, const void* p, size_t n) {
  static const char* hexd = "0123456789abcdef";
  const unsigned char* b = static_cast<const unsigned char*>(p);
  for (size_t i = 0; i < n; ++i) {
    out += hexd[b[i] >> 4];
    out += hexd[b[i] & 0xF];
  }
}

}  // namespace

// dump_bays("<UDCTRepairComponent pointer, hex>") ->
//   "state=<byte> count=<n> cap=<n>; 0:<20-byte hex>; 1:<20-byte hex>; ..." or "error: ...".
// Read-only: never writes anything.
DCT_EXPORT const char* dump_bays(const char* text) {
  char* end = nullptr;
  uintptr_t repairComp = static_cast<uintptr_t>(strtoull(text, &end, 16));
  if (!repairComp || !readable(reinterpret_cast<void*>(repairComp), 0x138))
    return answer("error: bad or unreadable UDCTRepairComponent pointer");

  uintptr_t owner = *reinterpret_cast<uintptr_t*>(repairComp + 0xa8);
  if (!readable(reinterpret_cast<void*>(owner), 0x169))
    return answer("error: bad owner (mainframe) pointer at +0xa8");
  unsigned char state = *reinterpret_cast<unsigned char*>(owner + 0x168);

  int32_t count = *reinterpret_cast<int32_t*>(repairComp + 0x130);
  int32_t cap = *reinterpret_cast<int32_t*>(repairComp + 0x134);
  uintptr_t arr = *reinterpret_cast<uintptr_t*>(repairComp + 0x128);

  char head[96];
  snprintf(head, sizeof head, "state=%u count=%d cap=%d", static_cast<unsigned>(state), count, cap);
  std::string out = head;

  int n = count;
  if (n < 0) n = 0;
  if (n > 64) n = 64;
  for (int i = 0; i < n; ++i) {
    uintptr_t entry = arr + static_cast<uintptr_t>(i) * 0x14;
    out += "; ";
    out += std::to_string(i);
    out += ":";
    if (arr && readable(reinterpret_cast<void*>(entry), 0x14)) {
      append_hex(out, reinterpret_cast<void*>(entry), 0x14);
    } else {
      out += "unreadable";
    }
  }
  return answer(out);
}

// image_base() -> "<hex>" : the live module base, for sanity-checking RVA math from Lua if needed.
DCT_EXPORT const char* image_base(const char*) {
  char buf[32];
  snprintf(buf, sizeof buf, "%llx", reinterpret_cast<unsigned long long>(GetModuleHandleW(nullptr)));
  return answer(buf);
}

namespace {
// Ghidra static address 0x14501fb10, RVA = static - 0x140000000 (confirmed PE ImageBase).
constexpr uintptr_t kTryInstallRva = 0x14501fb10ull - 0x140000000ull;

uintptr_t live_address(uintptr_t rva) {
  return reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)) + rva;
}
}  // namespace

// try_install("<DCTMainframe actor pointer, hex> <bay index>") ->
//   "called result=<0|1>; <dump_bays of the mainframe's BladeRepair component>" or "error: ...".
//
// Calls the game's own native FUN_14501fb10(mainframeActor, bayIndex) directly: this is the function the
// game's periodic bot-dispatch tick (FUN_14501fc50) itself calls to install a matching spare from a
// mainframe's hub magazine into a bay. It looks up a candidate spare via FUN_144fd1c10(), resolves the
// bay's expected category via FUN_145013f00(), writes the bay's repair-state entry via FUN_144fe6570(),
// and - unless in manual mode - dispatches job 0xd (install) to a bot. Nothing here bypasses any of that:
// this calls the exact same function the game calls on its own, just for a bay that has never held a blade.
DCT_EXPORT const char* try_install(const char* text) {
  char* end = nullptr;
  uintptr_t mainframe = static_cast<uintptr_t>(strtoull(text, &end, 16));
  if (!mainframe || !readable(reinterpret_cast<void*>(mainframe), 0x800))
    return answer("error: bad or unreadable DCTMainframe pointer");
  unsigned long bay = strtoul(end, nullptr, 10);
  if (bay >= 6) return answer("error: bay index must be 0-5 (FUN_14501fb10 rejects >=6)");

  using TryInstallFn = unsigned char(__fastcall*)(void*, unsigned int);
  auto fn = reinterpret_cast<TryInstallFn>(live_address(kTryInstallRva));
  unsigned char result = fn(reinterpret_cast<void*>(mainframe), static_cast<unsigned int>(bay));

  char head[32];
  snprintf(head, sizeof head, "called result=%u", static_cast<unsigned>(result));
  return answer(std::string(head));
}

// peek("<address, hex> <byte count, decimal>") -> "<hex bytes>" or "error: ...".
// Generic read-only memory dump, for exploring unknown offsets from Lua without rebuilding the DLL.
DCT_EXPORT const char* peek(const char* text) {
  char* end = nullptr;
  uintptr_t addr = static_cast<uintptr_t>(strtoull(text, &end, 16));
  long count = strtol(end, nullptr, 10);
  if (!addr || count <= 0 || count > 512) return answer("error: bad address or count (1-512)");
  if (!readable(reinterpret_cast<void*>(addr), static_cast<size_t>(count)))
    return answer("error: unreadable");
  std::string out;
  append_hex(out, reinterpret_cast<void*>(addr), static_cast<size_t>(count));
  return answer(out);
}

namespace {
// FUN_144fe6570: writes a 20-byte bay entry. RVA from Ghidra static address 0x144fe6570.
constexpr uintptr_t kWriteEntryRva = 0x144fe6570ull - 0x140000000ull;
// FUN_144fe4be0: transitions the repair component's active job. RVA from 0x144fe4be0.
constexpr uintptr_t kDispatchJobRva = 0x144fe4be0ull - 0x140000000ull;

bool parse_hex_byte(const char*& p, uint8_t& out) {
  auto hexval = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  int hi = hexval(p[0]);
  int lo = (hi >= 0) ? hexval(p[1]) : -1;
  if (hi < 0 || lo < 0) return false;
  out = static_cast<uint8_t>((hi << 4) | lo);
  p += 2;
  return true;
}
}  // namespace

// stock_bay("<DCTMainframe pointer, hex> <bay index, decimal> <20-byte entry, 40 hex chars>") ->
//   "wrote entry, dispatched job 0xd" or "error: ...".
//
// Writes a borrowed 20-byte bay entry (from a real blade installed elsewhere) into this bay via the
// game's own FUN_144fe6570, exactly like the native code does, then calls FUN_144fe4be0(repairComp, 0xd,
// bay, 0) to transition the repair component's active job to "install" (0xd) - passing 0 as the 4th
// argument so the function resolves the value from the bay entry we just wrote, the same way real
// callers (FUN_14501fb10) do, instead of us guessing what to pass directly.
DCT_EXPORT const char* stock_bay(const char* text) {
  const char* p = text;
  char* end = nullptr;
  uintptr_t mainframe = static_cast<uintptr_t>(strtoull(p, &end, 16));
  if (!mainframe || !readable(reinterpret_cast<void*>(mainframe), 0x800))
    return answer("error: bad or unreadable DCTMainframe pointer");
  p = end;
  while (*p == ' ') ++p;
  unsigned long bay = strtoul(p, &end, 10);
  if (bay >= 8) return answer("error: bay index must be 0-7");
  p = end;
  while (*p == ' ') ++p;

  uint8_t entry[20] = {};
  for (int i = 0; i < 20; ++i) {
    if (!parse_hex_byte(p, entry[i])) return answer("error: entry must be 40 hex chars (20 bytes)");
  }

  unsigned char state = *reinterpret_cast<unsigned char*>(mainframe + 0x168);
  if (state != 3) return answer("error: mainframe state != 3 (not active)");
  uintptr_t repairComp = *reinterpret_cast<uintptr_t*>(mainframe + 0x710);  // param_1[0xe2]
  if (!repairComp || !readable(reinterpret_cast<void*>(repairComp), 0x138))
    return answer("error: bad repair component pointer at mainframe+0x710");

  using WriteEntryFn = void(__fastcall*)(void*, unsigned int, void*);
  auto writeEntry = reinterpret_cast<WriteEntryFn>(live_address(kWriteEntryRva));
  writeEntry(reinterpret_cast<void*>(repairComp), static_cast<unsigned int>(bay), entry);

  using DispatchJobFn = void(__fastcall*)(void*, unsigned char, unsigned long long, unsigned long long);
  auto dispatchJob = reinterpret_cast<DispatchJobFn>(live_address(kDispatchJobRva));
  dispatchJob(reinterpret_cast<void*>(repairComp), 0xd, static_cast<unsigned long long>(bay), 0);

  return answer("wrote entry, dispatched job 0xd");
}

namespace {
// FUN_144d4d490(worldOrContext): resolves the per-world blade-registry singleton. Takes a real argument
// (a world/game-instance-ish pointer used as a lookup key) - NOT zero-arg as first assumed; that was a
// decompiler artifact in the one caller we'd read (a register value reused silently from earlier in that
// function, not re-shown in its pseudocode). We supply the world pointer ourselves, from Lua reflection.
constexpr uintptr_t kRegistryGetterRva = 0x144d4d490ull - 0x140000000ull;
// FUN_144d49a20(registry, id): resolves a blade ID to its index in the registry's record array.
constexpr uintptr_t kIdToIndexRva = 0x144d49a20ull - 0x140000000ull;
// FUN_144d41530(registry, roleByte, colourByte): mints a brand-new globally-unique blade, returns its ID.
constexpr uintptr_t kMintRva = 0x144d41530ull - 0x140000000ull;

using RegistryGetterFn = unsigned long long(__fastcall*)(unsigned long long);
using IdToIndexFn = int(__fastcall*)(unsigned long long, unsigned int);
using MintFn = int(__fastcall*)(unsigned long long, uint8_t, uint8_t);

unsigned long long get_registry(unsigned long long world) {
  auto getRegistry = reinterpret_cast<RegistryGetterFn>(live_address(kRegistryGetterRva));
  unsigned long long registry = getRegistry(world);
  if (!registry || !readable(reinterpret_cast<void*>(registry), 0x1f0)) return 0;
  return registry;
}

// Returns the record address for a blade ID, or 0 if not found/unreadable.
uintptr_t find_record(unsigned long long registry, int id) {
  auto idToIndex = reinterpret_cast<IdToIndexFn>(live_address(kIdToIndexRva));
  int index = idToIndex(registry, static_cast<unsigned int>(id));
  if (index == -1) return 0;
  uintptr_t arrayBase = *reinterpret_cast<uintptr_t*>(registry + 0x1e0);
  if (!arrayBase) return 0;
  uintptr_t record = arrayBase + 0x10 + static_cast<uintptr_t>(index) * 0x40;
  if (!readable(reinterpret_cast<void*>(record), 0x40)) return 0;
  return record;
}

// Every genuine blade record this mod has ever observed has flag4==1 and a 10-element/10-capacity
// stat array (see the top-of-file notes on the 0x40-byte record layout). A mismatch means the game's
// internal layout has moved underneath these hardcoded offsets - almost certainly a game update.
bool record_layout_ok(uintptr_t record) {
  if (!readable(reinterpret_cast<void*>(record), 0x40)) return false;
  uint8_t flag4 = *reinterpret_cast<uint8_t*>(record + 0x4);
  int32_t count = *reinterpret_cast<int32_t*>(record + 0x10);
  int32_t cap = *reinterpret_cast<int32_t*>(record + 0x14);
  return flag4 == 1 && count == 10 && cap == 10;
}
}  // namespace

// read_blade("<world pointer, hex> <id, decimal>") -> "index=<> record=<> raw=<80 hex chars>" or "error: ...".
//
// Read-only probe of a blade's registry record (0x40-byte stride array at registry+0x1e0+0x10,
// indexed via FUN_144d49a20's ID->index resolver), to learn the real byte values FUN_144d41530 wrote
// for role/colour when this blade was minted, before we mint anything ourselves.
DCT_EXPORT const char* read_blade(const char* text) {
  char* end = nullptr;
  unsigned long long world = strtoull(text, &end, 16);
  if (!world || !readable(reinterpret_cast<void*>(world), 0x10))
    return answer("error: bad world pointer");
  long id = strtol(end, nullptr, 10);
  if (id <= 0) return answer("error: bad id");

  unsigned long long registry = get_registry(world);
  if (!registry) return answer("error: bad registry pointer");

  uintptr_t record = find_record(registry, static_cast<int>(id));
  if (!record) return answer("error: id not found in registry");

  char head[64];
  snprintf(head, sizeof head, "record=%llx raw=", static_cast<unsigned long long>(record));
  std::string out(head);
  append_hex(out, reinterpret_cast<void*>(record), 0x40);
  return answer(out);
}

// read_stats("<world pointer, hex> <id, decimal>") ->
//   "record=<> arr=<> count=<> raw=<up to 240 hex chars>" or "error: ...".
//
// Read-only: FUN_141337f30 (the stat/identity copy step FUN_14500b480's build-order handler calls
// separately from minting) is a generic TArray<int64> copy whose destination is record+8 - meaning
// record+8 is a TArray data pointer and record+0x10 is its element count, not independent scalar
// "tbl"/"role" fields as first assumed. This dereferences that array and dumps its real contents,
// to find the blade's true blueprint identity instead of the colour scalar that turned out unreliable.
DCT_EXPORT const char* read_stats(const char* text) {
  char* end = nullptr;
  unsigned long long world = strtoull(text, &end, 16);
  if (!world || !readable(reinterpret_cast<void*>(world), 0x10))
    return answer("error: bad world pointer");
  long id = strtol(end, nullptr, 10);
  if (id <= 0) return answer("error: bad id");

  unsigned long long registry = get_registry(world);
  if (!registry) return answer("error: bad registry pointer");

  uintptr_t record = find_record(registry, static_cast<int>(id));
  if (!record) return answer("error: id not found in registry");

  uintptr_t arr = *reinterpret_cast<uintptr_t*>(record + 0x8);
  int32_t count = *reinterpret_cast<int32_t*>(record + 0x10);

  char head[96];
  snprintf(head, sizeof head, "record=%llx arr=%llx count=%d raw=",
            static_cast<unsigned long long>(record), static_cast<unsigned long long>(arr), count);
  std::string out(head);
  int32_t n = count;
  if (n < 0) n = 0;
  if (n > 30) n = 30;
  if (arr && n > 0 && readable(reinterpret_cast<void*>(arr), static_cast<size_t>(n) * 8)) {
    append_hex(out, reinterpret_cast<void*>(arr), static_cast<size_t>(n) * 8);
  } else {
    out += "(unreadable)";
  }
  return answer(out);
}

// mint_test("<world pointer, hex> <role byte, decimal> <colour byte, decimal>") ->
//   "minted id=<> raw=<80 hex chars>" or "error: ...".
//
// Calls the game's own FUN_144d41530(registry, role, colour) to mint a brand-new, globally-unique blade
// in the registry - an orphaned registry entry, not attached to any bay (like a workbench-crafted spare
// nobody has placed yet). Then reads back its raw record so we can see exactly what got stored, to learn
// the real role/colour encoding empirically rather than guessing from decompiled bit-math.
DCT_EXPORT const char* mint_test(const char* text) {
  char* end = nullptr;
  unsigned long long world = strtoull(text, &end, 16);
  if (!world || !readable(reinterpret_cast<void*>(world), 0x10))
    return answer("error: bad world pointer");
  long role = strtol(end, &end, 10);
  long colour = strtol(end, nullptr, 10);
  if (role < 0 || role > 255 || colour < 0 || colour > 255) return answer("error: role/colour must be 0-255");

  unsigned long long registry = get_registry(world);
  if (!registry) return answer("error: bad registry pointer");

  auto mint = reinterpret_cast<MintFn>(live_address(kMintRva));
  int newId = mint(registry, static_cast<uint8_t>(role), static_cast<uint8_t>(colour));
  if (newId < 1) return answer("error: mint failed (returned 0 - cap reached, or bad registry state)");

  uintptr_t record = find_record(registry, newId);
  char head[64];
  snprintf(head, sizeof head, "minted id=%d record=%llx raw=", newId, static_cast<unsigned long long>(record));
  std::string out(head);
  if (record) {
    append_hex(out, reinterpret_cast<void*>(record), 0x40);
  } else {
    out += "(could not re-read record)";
  }
  return answer(out);
}

namespace {
// FUN_141337f30(dstArrayStruct, srcArrayStruct): generic TArray<int64> assignment (grows/reallocates
// dst, then memcpy's src's elements in). The real build-order handler (FUN_14500b480) uses this to
// attach a blueprint's stat-block onto a freshly-minted blade, copying from the craft order object -
// we copy from an existing blade of the same blueprint instead, since we don't have an order object.
constexpr uintptr_t kCopyStatsRva = 0x141337f30ull - 0x140000000ull;
using CopyStatsFn = void*(__fastcall*)(void*, void*);
}  // namespace

// mint_clone("<world pointer, hex> <reference id, decimal>") ->
//   "minted id=<> record=<> raw=<80 hex chars>" or "error: ...".
//
// Mints a brand-new, globally-unique blade (roleByte=1 - confirmed empirically to be the value real
// blades use, matching FUN_144d59bd0's tableSize=10 branch; colour read directly off the reference
// blade's own record+0x18), then copies the reference blade's stat-block (its real blueprint
// identity/stats) onto it via the game's own FUN_141337f30, instead of borrowing an existing spare
// from the shelf. The reference blade is left completely untouched.
DCT_EXPORT const char* mint_clone(const char* text) {
  char* end = nullptr;
  unsigned long long world = strtoull(text, &end, 16);
  if (!world || !readable(reinterpret_cast<void*>(world), 0x10))
    return answer("error: bad world pointer");
  long refId = strtol(end, nullptr, 10);
  if (refId <= 0) return answer("error: bad reference id");

  unsigned long long registry = get_registry(world);
  if (!registry) return answer("error: bad registry pointer");

  uintptr_t refRecord = find_record(registry, static_cast<int>(refId));
  if (!refRecord) return answer("error: reference id not found in registry");

  // Every real blade we've ever seen has flag4==1 and a 10-element/10-capacity stat array (see the
  // top-of-file notes on the 0x40-byte record layout). If the reference doesn't match that, this
  // build's record layout has moved (most likely a game update) and this offset map can't be
  // trusted - bail out before touching anything, rather than mint/write against the wrong bytes.
  if (!record_layout_ok(refRecord)) {
    return answer("error: layout mismatch - this game build doesn't match BladeStocker's native "
                   "offsets (likely a game update). Nothing was changed.");
  }
  uint8_t colour = *reinterpret_cast<uint8_t*>(refRecord + 0x18);

  auto mint = reinterpret_cast<MintFn>(live_address(kMintRva));
  int newId = mint(registry, static_cast<uint8_t>(1), colour);
  if (newId < 1) return answer("error: mint failed (returned 0 - cap reached, or bad registry state)");

  uintptr_t newRecord = find_record(registry, newId);
  if (!newRecord) return answer("error: minted but could not re-read new record");

  // Same check on the freshly minted record, before copying stats onto it: if the mint function
  // itself didn't produce what this layout predicts, something shifted - stop before corrupting it
  // further. The blade is minted but left unconfigured; nothing else is touched.
  if (!record_layout_ok(newRecord)) {
    return answer("error: layout mismatch after mint - this game build doesn't match BladeStocker's "
                   "native offsets (likely a game update). A blade was minted but left unconfigured; "
                   "nothing else was changed.");
  }

  auto copyStats = reinterpret_cast<CopyStatsFn>(live_address(kCopyStatsRva));
  copyStats(reinterpret_cast<void*>(newRecord + 0x8), reinterpret_cast<void*>(refRecord + 0x8));

  char head[64];
  snprintf(head, sizeof head, "minted id=%d record=%llx raw=", newId, static_cast<unsigned long long>(newRecord));
  std::string out(head);
  append_hex(out, reinterpret_cast<void*>(newRecord), 0x40);
  return answer(out);
}

// scan_registry("<world pointer, hex> <start index, decimal> <max rows, decimal>") ->
//   "total=<count> rows: <idx>:id=<>,flag4=<>,tbl=<>,role=<>,colour=<>,job=<>,instock=<>; ..." or "error: ...".
//
// Read-only census of the registry's record array by raw index (not by ID lookup), so we can see every
// record at once - including ones never referenced by any bay we've already dumped - to spot built,
// unused spares (sitting in a magazine, not installed anywhere) by their field pattern.
DCT_EXPORT const char* scan_registry(const char* text) {
  char* end = nullptr;
  unsigned long long world = strtoull(text, &end, 16);
  if (!world || !readable(reinterpret_cast<void*>(world), 0x10))
    return answer("error: bad world pointer");
  long startIndex = strtol(end, &end, 10);
  long maxRows = strtol(end, nullptr, 10);
  if (startIndex < 0 || maxRows <= 0 || maxRows > 300) return answer("error: bad start/max (max 300 rows)");

  unsigned long long registry = get_registry(world);
  if (!registry) return answer("error: bad registry pointer");
  if (!readable(reinterpret_cast<void*>(registry + 0x1e0), 0xc)) return answer("error: unreadable registry header");

  uintptr_t arrayBase = *reinterpret_cast<uintptr_t*>(registry + 0x1e0);
  int32_t total = *reinterpret_cast<int32_t*>(registry + 0x1e8);
  if (!arrayBase || total <= 0) return answer("error: empty or null registry array");

  char head[48];
  snprintf(head, sizeof head, "total=%d rows: ", total);
  std::string out(head);
  char row[192];
  long endIndex = startIndex + maxRows;
  if (endIndex > total) endIndex = total;
  for (long i = startIndex; i < endIndex; ++i) {
    uintptr_t record = arrayBase + 0x10 + static_cast<uintptr_t>(i) * 0x40;
    if (!readable(reinterpret_cast<void*>(record), 0x40)) continue;
    int32_t id = *reinterpret_cast<int32_t*>(record + 0x0);
    uint8_t flag4 = *reinterpret_cast<uint8_t*>(record + 0x4);
    int32_t tbl = *reinterpret_cast<int32_t*>(record + 0x10);
    int32_t role = *reinterpret_cast<int32_t*>(record + 0x14);
    // Only the low byte of +0x18 is the real colour value - the upper 3 bytes get reused for other
    // bookkeeping once a blade has cycled through more lifecycle events, so reading the full int32
    // produced garbage for anything but a freshly-minted, never-touched record.
    uint8_t colour = *reinterpret_cast<uint8_t*>(record + 0x18);
    int32_t job = *reinterpret_cast<int32_t*>(record + 0x1c);
    uint8_t instock = *reinterpret_cast<uint8_t*>(record + 0x3c);
    // record+8 is a TArray<int64> pointer (FUN_141337f30's copy destination); element[2] is a stable
    // per-blueprint identity value (repeated at elements 2-5), unlike colour which several different
    // blueprints can share. 0 if unreadable/too short, which never matches a real recipe id.
    uintptr_t statArr = *reinterpret_cast<uintptr_t*>(record + 0x8);
    int32_t statCount = *reinterpret_cast<int32_t*>(record + 0x10);
    unsigned long long recipe = 0;
    if (statArr && statCount > 2 && readable(reinterpret_cast<void*>(statArr + 2 * 8), 8)) {
      recipe = *reinterpret_cast<unsigned long long*>(statArr + 2 * 8);
    }
    snprintf(row, sizeof row, "%ld:id=%d,flag4=%u,tbl=%d,role=%d,colour=%u,job=%d,instock=%u,recipe=%llu; ",
             i, id, flag4, tbl, role, colour, job, instock, recipe);
    out += row;
  }
  return answer(out);
}

namespace {
// FUN_145013f00(mainframe, &outCategory, bayIndex): resolves bayIndex's assigned category, 0 if this
// index isn't a real, configured physical bay on this mainframe. Same check FUN_14501fb10 itself uses.
constexpr uintptr_t kBayCategoryRva = 0x145013f00ull - 0x140000000ull;
using BayCategoryFn = void*(__fastcall*)(unsigned long long, long long*, unsigned int);
}  // namespace

// bay_category("<mainframe pointer, hex> <bay index, decimal>") -> "category=<hex>" or "error: ...".
//
// Read-only: asks the game's own native code whether bayIndex is a real, configured physical bay on
// this mainframe, instead of guessing a fixed bay-count field ourselves.
DCT_EXPORT const char* bay_category(const char* text) {
  char* end = nullptr;
  unsigned long long mainframe = strtoull(text, &end, 16);
  if (!mainframe || !readable(reinterpret_cast<void*>(mainframe), 0x800))
    return answer("error: bad mainframe pointer");
  long bay = strtol(end, nullptr, 10);
  if (bay < 0 || bay > 31) return answer("error: bad bay index");

  auto fn = reinterpret_cast<BayCategoryFn>(live_address(kBayCategoryRva));
  long long category = 0;
  fn(mainframe, &category, static_cast<unsigned int>(bay));

  char buf[32];
  snprintf(buf, sizeof buf, "category=%llx", static_cast<unsigned long long>(category));
  return answer(buf);
}
