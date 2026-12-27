-- BladeStocker: Copy (HOME) / Paste (INS) blade stocking for empty mainframe bays. See README.md.
-- Build the DLL first: src/build.ps1
local lib, reason = DCT.dll("DumpRepair.dll")
if not lib then
  DCT.warn("running without the DLL: %s", tostring(reason))
  return
end

local base, err = lib.call("image_base")
DCT.log("BladeStocker loaded, game module base = %s (%s)", tostring(base), tostring(err))

-- Flip to true for a full per-bay trace (mint/stock/burn-in results, raw before/after dumps).
local DEV = false
local function devlog(...)
  if DEV then DCT.log(...) end
end

-- Set once mint_clone reports its native layout sanity check failed (see DumpRepair.cpp's
-- record_layout_ok) - almost certainly a game update that moved the offsets this DLL was built
-- against. Once true, HOME/INS refuse to do anything further for the rest of this session rather
-- than risk silently writing to the wrong bytes.
local incompatible = false
local function check_incompatible(result)
  if result and result:find("layout mismatch", 1, true) then
    incompatible = true
    DCT.log("BladeStocker: %s", result)
    DCT.toast("BladeStocker: incompatible with this game version - disabled, see log", "error")
    return true
  end
  return false
end

local function get_world_addr(tag)
  local worlds = FindAllOf("World")
  if worlds and #worlds > 0 then
    local ok, addr = pcall(function() return worlds[1]:GetAddress() end)
    if ok then return addr end
  end
  local actor = DCT.aim({ through = true, reach = 2000 })
  if actor then
    local ok, w = pcall(function() return actor:GetWorld() end)
    if ok and w then
      local ok2, addr = pcall(function() return w:GetAddress() end)
      if ok2 then return addr end
    end
  end
  DCT.log("%s: could not resolve a world pointer", tag)
  return nil
end

local function le_hex(v)
  return string.format("%02x%02x%02x%02x", v % 256, math.floor(v / 256) % 256,
    math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
end

-- "$350 000": a money amount with a $ sign and spaces between thousands.
local function format_money(v)
  local sign = v < 0 and "-" or ""
  local digits = tostring(math.floor(math.abs(v)))
  local grouped = digits:reverse():gsub("(%d%d%d)", "%1 "):reverse():gsub("^%s+", "")
  return "$" .. sign .. grouped
end

-- mint_clone copies a blade's native registry record (its parts/colour), but a separate, fully
-- reflected struct - DCTBladeRegistryComponent.BladeS.Items[i].Blade (FDCTBlade) - carries its own
-- bBurnedIn flag, which a freshly minted blade starts false (so it showed "not burned in" in the
-- mainframe UI even though it works). No DLL needed: this is a normal UPROPERTY, so just find the
-- new id's entry and set it true to match the reference it was cloned from.
local function mark_burned_in(id)
  local ok, regs = pcall(FindAllOf, "DCTBladeRegistryComponent")
  if not ok or not regs or not regs[1] then return false end
  local okItems, items = pcall(function() return regs[1].BladeS.Items end)
  if not okItems or not items then return false end
  for i = 1, #items do
    local okBlade, blade = pcall(function() return items[i].Blade end)
    if okBlade and blade.ID == id then
      local okSet = pcall(function() blade.bBurnedIn = true end)
      return okSet
    end
  end
  return false
end

-- Borrowing an existing spare (via stock_bay) turned out to leave the Hub's own shelf/magazine stock
-- tracking un-updated - the blade would then be referenced both by the shelf and by the mainframe bay
-- at once, a real duplicate-reference risk. mint_clone avoids this entirely: it mints a brand-new,
-- globally-unique blade via the game's own FUN_144d41530, then copies the reference blade's stat-block
-- (via the game's own FUN_141337f30) so it's a complete, correctly-typed blueprint - never touching or
-- referencing the shelf at all. So COPY just remembers which blade id to use as the reference.
local copiedRefId = nil
local copiedFrom = nil
local copiedUnitCost = nil

-- Builds {FName comparison index -> part price} from the live hardware catalog. A blade's own
-- stat-block (see mint_clone above) is literally its 10 parts' FName comparison indices, so summing
-- each element's price here gives the blade's real build cost with no extra native code needed.
local function build_part_price_index()
  local ok, catalogs = pcall(FindAllOf, "DCTHardwareCatalog")
  if not ok or not catalogs or not catalogs[1] then return nil end
  local catalog = catalogs[1]
  local idxToPrice = {}
  local okParts, parts = pcall(function() return catalog.Parts end)
  if not okParts or not parts then return nil end
  for i = 1, #parts do
    local p = parts[i]
    local okIdx, idx = pcall(function() return p.ID:GetComparisonIndex() end)
    local okPrice, price = pcall(function() return p.Price end)
    if okIdx and okPrice then idxToPrice[idx] = price end
  end
  return idxToPrice
end

-- Sums a blade's build cost from its own stat-block (read_stats' raw hex: ten 8-byte little-endian
-- elements, one per part - see mint_clone's comment above for how this was found).
local function blade_cost(worldAddr, id, idxToPrice)
  local raw, err = lib.call("read_stats", string.format("%x %d", worldAddr, id))
  local hex = raw and raw:match("raw=(%x+)")
  if not hex then return nil, err or "no raw stats" end
  local total = 0
  for i = 1, #hex, 16 do
    local elem = hex:sub(i, i + 15)
    if #elem == 16 then
      local idx = tonumber(elem:sub(1, 2), 16) + tonumber(elem:sub(3, 4), 16) * 256
        + tonumber(elem:sub(5, 6), 16) * 65536 + tonumber(elem:sub(7, 8), 16) * 16777216
      total = total + (idxToPrice[idx] or 0)
    end
  end
  return total
end

local function first_occupied_bay_id(dump)
  if not dump then return nil end
  for bay = 0, 7 do
    local entryHex = dump:match(bay .. ":(%x+)")
    if entryHex and #entryHex >= 40 then
      local dHex = entryHex:sub(25, 32)
      if dHex ~= "00000000" then
        local eHex = entryHex:sub(33, 40)
        return tonumber(eHex:sub(1, 2), 16) + tonumber(eHex:sub(3, 4), 16) * 256
          + tonumber(eHex:sub(5, 6), 16) * 65536 + tonumber(eHex:sub(7, 8), 16) * 16777216
      end
    end
  end
  return nil
end

-- COPY: aim at a mainframe that already has at least one correctly-typed blade in a bay, press HOME.
-- Remembers that blade's id as the reference for PASTE's mint_clone calls.
DCT.key("HOME", nil, function()
  if incompatible then DCT.toast("BladeStocker: disabled - incompatible with this game version", "error") return end
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then DCT.log("Copy: not looking at anything") return end
  local okR, repairComp = pcall(function() return actor.BladeRepair end)
  if not okR or not repairComp then DCT.log("Copy: no BladeRepair component") return end
  local okRA, repairAddr = pcall(function() return repairComp:GetAddress() end)
  if not okRA then DCT.log("Copy: couldn't get address") return end

  local dump = lib.call("dump_bays", string.format("%x", repairAddr))
  local id = first_occupied_bay_id(dump)
  if not id then DCT.log("Copy: %s has no occupied bay to copy from", tostring(actor)) return end

  local worldAddr = get_world_addr("Copy")
  local idxToPrice = worldAddr and build_part_price_index()
  local unitCost = idxToPrice and blade_cost(worldAddr, id, idxToPrice)

  copiedRefId = id
  copiedFrom = tostring(actor)
  copiedUnitCost = unitCost
  DCT.log("Copy: from %s, reference blade id=%d, unit cost=%s", copiedFrom, id, tostring(unitCost))
  if unitCost then
    DCT.toast(string.format("BladeStocker: copied blade id=%d as reference (%s/blade)", id, format_money(unitCost)), "success")
  else
    DCT.toast(string.format("BladeStocker: copied blade id=%d as reference (cost unknown)", id), "warning")
  end
end)

-- PASTE: aim at a mainframe with empty bays, press Insert. For each empty bay, mints a brand-new
-- blade cloned from the reference COPY last captured, and stocks it in via stock_bay. No duplicate
-- IDs (each mint is globally unique), no shelf/magazine interaction at all.
DCT.key("INS", nil, function()
  if incompatible then DCT.toast("BladeStocker: disabled - incompatible with this game version", "error") return end
  if not copiedRefId then DCT.log("Paste: press HOME over a correctly-stocked mainframe first") return end
  local refId = copiedRefId
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then DCT.log("Insert: not looking at anything") return end
  local okR, repairComp = pcall(function() return actor.BladeRepair end)
  if not okR or not repairComp then DCT.log("Insert: no BladeRepair component") return end
  local okA, mfAddr = pcall(function() return actor:GetAddress() end)
  local okRA, repairAddr = pcall(function() return repairComp:GetAddress() end)
  if not okA or not okRA then DCT.log("Insert: couldn't get addresses") return end

  local worldAddr = get_world_addr("Paste")
  if not worldAddr then return end

  local before = lib.call("dump_bays", string.format("%x", repairAddr))
  devlog("Insert: target %s ref=%d (copied from %s) before -> %s", tostring(actor), refId, tostring(copiedFrom), tostring(before))

  -- Find empty bay indices on the target mainframe. Every mainframe has a fixed 8 bays (0-7),
  -- confirmed in-game - FUN_145013f00 ("bay_category") turned out to resolve some other internal
  -- object, not the player-facing actor, so it can't be used as a per-mainframe bay count.
  local emptyBays = {}
  for bay = 0, 7 do
    local entryHex = before and before:match(bay .. ":(%x+)")
    local occupied = entryHex ~= nil and #entryHex >= 32 and entryHex:sub(25, 32) ~= "00000000"
    if not occupied then table.insert(emptyBays, bay) end
  end
  devlog("Insert: empty bays: %s", table.concat(emptyBays, ","))
  if #emptyBays == 0 then
    DCT.log("Insert: nothing to stock")
    DCT.toast("BladeStocker: no empty bays here", "info")
    return
  end

  -- Cost check: DCTGameState's own CanAfford/TrySpendMoney (Hardware category, like a normal
  -- workbench build) - not a raw CompanyMoney write, so the HUD and finance stats update correctly.
  local unitCost = copiedUnitCost
  local gameState = FindAllOf("DCTGameState")[1]
  if unitCost and gameState then
    local totalCost = unitCost * #emptyBays
    local okAfford, canAfford = pcall(function() return gameState:CanAfford(totalCost) end)
    if not okAfford or not canAfford then
      DCT.log("Insert: can't afford %d (unit=%d x %d bays)", totalCost, unitCost, #emptyBays)
      DCT.toast(string.format("BladeStocker: can't afford %s for %d bay(s)", format_money(totalCost), #emptyBays), "error")
      return
    end
  else
    devlog("Insert: cost unknown (unitCost=%s, gameState=%s) - stocking for free", tostring(unitCost), tostring(gameState))
  end

  -- Mint a fresh clone for each empty bay and stock it in, paying per bay actually stocked.
  local stocked = {}
  for _, bay in ipairs(emptyBays) do
    local mr, me = lib.call("mint_clone", string.format("%x %d", worldAddr, refId))
    if check_incompatible(mr) then break end
    local newId = mr and tonumber(mr:match("minted id=(%d+)"))
    if not newId then
      -- A failed mint is a "stuck" condition (cap reached, bad registry state), not a per-bay
      -- fluke - it'll fail identically for every remaining bay, so stop instead of spamming the log.
      DCT.log("Insert: bay %d - mint_clone failed, stopping: %s", bay, tostring(mr or me))
      DCT.toast("BladeStocker: mint failed - hit DCTBladeSettings.MaxBlades? (see log)", "error")
      break
    else
      local entry = "a3d7020000000000" .. "00000000" .. "01000000" .. le_hex(newId)
      local r, e = lib.call("stock_bay", string.format("%x %d %s", mfAddr, bay, entry))
      devlog("Insert: bay %d <- minted id=%d -> %s", bay, newId, tostring(r or e))
      local burnedOk = mark_burned_in(newId)
      if not burnedOk then DCT.log("Insert: bay %d - could not mark id=%d as burned in", bay, newId) end
      table.insert(stocked, string.format("bay%d=id%d", bay, newId))
      if unitCost and gameState then
        pcall(function() gameState:TrySpendMoney(unitCost, 5) end)
      end
    end
  end

  DCT.log("Insert: stocked %d bay(s) [%s]", #stocked, table.concat(stocked, ", "))
  if DEV then
    local after = lib.call("dump_bays", string.format("%x", repairAddr))
    devlog("Insert: after -> %s", tostring(after))
  end
  if #stocked > 0 then
    if unitCost and gameState then
      DCT.toast(string.format("BladeStocker: stocked %d bay(s), spent %s", #stocked, format_money(unitCost * #stocked)), "success")
    else
      DCT.toast(string.format("BladeStocker: stocked %d bay(s) from reference id=%d", #stocked, refId), "success")
    end
  else
    DCT.toast("BladeStocker: nothing stocked - mint_clone failed, see log", "error")
  end
end)
