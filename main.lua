-- BladeStocker Phase 1: read-only diagnostic. Press F9 while looking at a mainframe to dump the raw
-- per-bay repair-state bytes (UDCTRepairComponent+0x128) that UE4SS/Lua reflection normally can't see.
-- Build the DLL first: src/build.ps1
local lib, reason = DCT.dll("DumpRepair.dll")
if not lib then
  DCT.warn("running without the DLL: %s", tostring(reason))
  return
end

local base, err = lib.call("image_base")
DCT.log("BladeStocker loaded, game module base = %s (%s)", tostring(base), tostring(err))

-- Finds whichever mainframe currently has a bay entry ending in the given 8-char little-endian E value
-- (e.g. "62010000" for E=354), to identify where a borrowed entry actually came from.
DCT.key("F5", nil, function()
  local needle = "72010000" -- id=370, little-endian (Mainframe 38)
  local list = DCT.find_all("DCTMainframe")
  local found = 0
  for i = 1, #list do
    local mf = list[i]
    local ok, repairComp = pcall(function() return mf.BladeRepair end)
    if ok and repairComp then
      local okAddr, addr = pcall(function() return repairComp:GetAddress() end)
      if okAddr then
        local r = lib.call("dump_bays", string.format("%x", addr))
        if r and r:find(needle, 1, true) then
          local n = mf.RackName
          local name = (type(n) == "string") and n or (n and n:ToString() or "?")
          local okRG, rg = pcall(function() return mf.RackGroup end)
          local okSw, sw = pcall(function() return mf.bSwapByGroupColor end)
          DCT.log("F5: found %s RackGroup=%s bSwapByGroupColor=%s -> %s", name,
            tostring(okRG and rg or "?"), tostring(okSw and sw or "?"), r)
          found = found + 1
        end
      end
    end
  end
  DCT.log("F5: scanned %d mainframes, %d match(es)", #list, found)
end)

DCT.key("F9", nil, function()
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then
    DCT.log("F9: not looking at anything")
    return
  end
  local ok, repairComp = pcall(function() return actor.BladeRepair end)
  if not ok or not repairComp then
    DCT.log("F9: %s has no BladeRepair component (%s)", tostring(actor), tostring(repairComp))
    return
  end
  local ok2, addr = pcall(function() return repairComp:GetAddress() end)
  if not ok2 then
    DCT.log("F9: couldn't get BladeRepair's address: %s", tostring(addr))
    return
  end
  local r, e = lib.call("dump_bays", string.format("%x", addr))
  DCT.log("F9: %s -> %s", tostring(actor), tostring(r or e))
end)

-- Phase 2: calls the game's own FUN_14501fb10 (the function its periodic bot-dispatch tick calls to
-- install a matching spare into a bay) directly, bay by bay, on whatever mainframe you're looking at.
-- No raw array/job writes from us - this is the exact same call the game makes on its own.
DCT.key("F6", nil, function()
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then
    DCT.log("F6: not looking at anything")
    return
  end
  local ok, repairComp = pcall(function() return actor.BladeRepair end)
  if not ok or not repairComp then
    DCT.log("F6: %s has no BladeRepair component (%s)", tostring(actor), tostring(repairComp))
    return
  end
  local okA, mfAddr = pcall(function() return actor:GetAddress() end)
  local okR, repairAddr = pcall(function() return repairComp:GetAddress() end)
  if not okA or not okR then
    DCT.log("F6: couldn't get addresses (mf=%s repair=%s)", tostring(mfAddr), tostring(repairAddr))
    return
  end
  local before = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("F6: %s before -> %s", tostring(actor), tostring(before))
  for bay = 0, 5 do
    local r, e = lib.call("try_install", string.format("%x %d", mfAddr, bay))
    DCT.log("F6: bay %d -> %s", bay, tostring(r or e))
  end
  local after = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("F6: %s after -> %s", tostring(actor), tostring(after))
end)

-- Exploration: before calling FUN_144d41530 (add-spare-to-magazine) for real, peek at the hub's own
-- memory at the offsets that function reads/writes (+0xa8 owner ptr, +0x1e0/0x1e8/0x1ec array/count/cap,
-- +0x128 id counter, +0x200 free-slot counter) to sanity-check it's really the object that function wants.
DCT.key("F7", nil, function()
  local hubs = DCT.find_all("DCTBotHub")
  if not hubs or #hubs == 0 then
    DCT.log("F7: no DCTBotHub found")
    return
  end
  local hub = hubs[1]
  local ok, hubAddr = pcall(function() return hub:GetAddress() end)
  if not ok then
    DCT.log("F7: couldn't get hub address: %s", tostring(hubAddr))
    return
  end
  DCT.log("F7: hub=%s addr=%x", tostring(hub), hubAddr)
  local function peek(offset, n, label)
    local r, e = lib.call("peek", string.format("%x %d", hubAddr + offset, n))
    DCT.log("F7: +0x%x (%s, %d bytes) -> %s", offset, label, n, tostring(r or e))
  end
  peek(0xa8, 8, "owner ptr?")
  peek(0x1e0, 8, "array ptr?")
  peek(0x1e8, 4, "count?")
  peek(0x1ec, 4, "cap?")
  peek(0x128, 4, "id counter?")
  peek(0x200, 4, "free-slot counter?")
  -- If +0xa8 looks like a real pointer, peek 0x168 bytes into it for the "state==3" byte too.
  local ownerHex = lib.call("peek", string.format("%x %d", hubAddr + 0xa8, 8))
  if ownerHex and ownerHex ~= "" and not ownerHex:find("error") then
    -- little-endian hex -> integer
    local owner = 0
    for i = 7, 0, -1 do
      owner = owner * 256 + tonumber(ownerHex:sub(i * 2 + 1, i * 2 + 2), 16)
    end
    if owner ~= 0 then
      local r, e = lib.call("peek", string.format("%x %d", owner + 0x168, 1))
      DCT.log("F7: owner+0x168 (state byte) -> %s", tostring(r or e))
    end
  end
end)

-- Phase 2: stocks bay 0 with blade id=847 - a real, fully-built "colour B" blade (flag4=1, tbl=10,
-- role=10, colour=1, matching Mainframe 86's installed blades exactly) that the scan_registry census
-- found is NOT one of Mainframe 86's 8 installed bays (844,845,846,848,849,850,851,852) - i.e. an
-- apparently-unused shelf spare, not a duplicate of something already installed. A=186275,B=0,C=0 idle,
-- D=1,E=847. Only touches bay 0. You have a save backup; watch what actually happens in-game after this.
local BORROWED_ENTRY = "a3d702000000000000000000010000004f030000"
DCT.key("F8", nil, function()
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then
    DCT.log("F8: not looking at anything")
    return
  end
  local ok, repairComp = pcall(function() return actor.BladeRepair end)
  if not ok or not repairComp then
    DCT.log("F8: %s has no BladeRepair component (%s)", tostring(actor), tostring(repairComp))
    return
  end
  local okA, mfAddr = pcall(function() return actor:GetAddress() end)
  local okR, repairAddr = pcall(function() return repairComp:GetAddress() end)
  if not okA or not okR then
    DCT.log("F8: couldn't get addresses (mf=%s repair=%s)", tostring(mfAddr), tostring(repairAddr))
    return
  end
  local before = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("F8: %s before -> %s", tostring(actor), tostring(before))
  local r, e = lib.call("stock_bay", string.format("%x 0 %s", mfAddr, BORROWED_ENTRY))
  DCT.log("F8: stock_bay bay 0 -> %s", tostring(r or e))
  local after = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("F8: %s after -> %s", tostring(actor), tostring(after))
end)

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

-- Read-only: dumps a blade's registry record (role/colour/stock bytes) by its known E/id value, to learn
-- the real byte encoding before minting anything ourselves. No writes at all.
DCT.key("F4", nil, function()
  local worldAddr = get_world_addr("F4")
  if not worldAddr then return end
  -- Verify mint_clone's stat-block copy actually worked: compare the clone's stat array against its
  -- reference (844) - should be byte-identical if FUN_141337f30's copy really ran.
  local ids = {872,844}
  for _,id in ipairs(ids) do
    local r, e = lib.call("read_stats", string.format("%x %d", worldAddr, id))
    DCT.log("F4: read_stats(%d) -> %s", id, tostring(r or e))
  end
end)

-- mint_clone test: mints a new blade (role=1, colour=1) and copies id=844's stat-block onto it via the
-- real FUN_141337f30, instead of borrowing an existing spare. id=844 itself is untouched - check it's
-- unaffected after this.
DCT.key("F3", nil, function()
  local worldAddr = get_world_addr("F3")
  if not worldAddr then return end
  local r, e = lib.call("mint_clone", string.format("%x 1 844", worldAddr))
  DCT.log("F3: mint_clone(colour=1, ref=844) -> %s", tostring(r or e))
end)

-- Read-only census of the registry's record array (by raw index, not by known ID) to spot built,
-- unused spares sitting in a magazine somewhere, not referenced by any bay we've already dumped.
DCT.key("F2", nil, function()
  local worldAddr = get_world_addr("F2")
  if not worldAddr then return end
  local r, e = lib.call("scan_registry", string.format("%x 0 150", worldAddr))
  DCT.log("F2: scan_registry(0,150) -> %s", tostring(r or e))
end)

-- Debug: peek mainframe+0x5c0 (slot-def array ptr) and +0x5c8 (bay_category's bound-check field) raw,
-- to find out why bay_category() always reports category=0 even on Mainframe 86's 8 real bays.
DCT.key("DEL", nil, function()
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then DCT.log("DEL: not looking at anything") return end
  local ok, mfAddr = pcall(function() return actor:GetAddress() end)
  if not ok then DCT.log("DEL: no address") return end
  local r = lib.call("peek", string.format("%x 16", mfAddr + 0x5c0))
  DCT.log("DEL: %s +0x5c0..0x5d0 -> %s", tostring(actor), tostring(r))
end)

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
  if not copiedRefId then DCT.log("Paste: press HOME over a correctly-stocked mainframe first") return end
  local refId = copiedRefId
  local actor = DCT.aim({ through = true, reach = 2000 })
  if not actor then DCT.log("Insert: not looking at anything") return end
  local okR, repairComp = pcall(function() return actor.BladeRepair end)
  if not okR or not repairComp then DCT.log("Insert: no BladeRepair component") return end
  local okA, mfAddr = pcall(function() return actor:GetAddress() end)
  local okRA, repairAddr = pcall(function() return repairComp:GetAddress() end)
  if not okA or not okRA then DCT.log("Insert: couldn't get addresses") return end

  local worldAddr = get_world_addr("F1")
  if not worldAddr then return end

  local before = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("Insert: target %s ref=%d (copied from %s) before -> %s", tostring(actor), refId, tostring(copiedFrom), tostring(before))

  -- Find empty bay indices on the target mainframe. Every mainframe has a fixed 8 bays (0-7),
  -- confirmed in-game - FUN_145013f00 ("bay_category") turned out to resolve some other internal
  -- object, not the player-facing actor, so it can't be used as a per-mainframe bay count.
  local emptyBays = {}
  for bay = 0, 7 do
    local entryHex = before and before:match(bay .. ":(%x+)")
    local occupied = entryHex ~= nil and #entryHex >= 32 and entryHex:sub(25, 32) ~= "00000000"
    if not occupied then table.insert(emptyBays, bay) end
  end
  DCT.log("Insert: empty bays: %s", table.concat(emptyBays, ","))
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
    DCT.log("Insert: cost unknown (unitCost=%s, gameState=%s) - stocking for free", tostring(unitCost), tostring(gameState))
  end

  -- Mint a fresh clone for each empty bay and stock it in, paying per bay actually stocked.
  local stocked = {}
  for _, bay in ipairs(emptyBays) do
    local mr, me = lib.call("mint_clone", string.format("%x %d", worldAddr, refId))
    local newId = mr and tonumber(mr:match("minted id=(%d+)"))
    if not newId then
      DCT.log("Insert: bay %d - mint_clone failed: %s", bay, tostring(mr or me))
    else
      local entry = "a3d7020000000000" .. "00000000" .. "01000000" .. le_hex(newId)
      local r, e = lib.call("stock_bay", string.format("%x %d %s", mfAddr, bay, entry))
      DCT.log("Insert: bay %d <- minted id=%d -> %s", bay, newId, tostring(r or e))
      local burnedOk = mark_burned_in(newId)
      if not burnedOk then DCT.log("Insert: bay %d - could not mark id=%d as burned in", bay, newId) end
      table.insert(stocked, string.format("bay%d=id%d", bay, newId))
      if unitCost and gameState then
        pcall(function() gameState:TrySpendMoney(unitCost, 5) end)
      end
    end
  end

  local after = lib.call("dump_bays", string.format("%x", repairAddr))
  DCT.log("Insert: stocked [%s]; after -> %s", table.concat(stocked, ", "), tostring(after))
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
