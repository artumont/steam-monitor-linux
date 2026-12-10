# Missing functions

Targets from the Windows pattern set with no verified Linux anchor yet. Pick one, prove the address, add it to the configs.

Current coverage: x32 32 of 36 (28 in `steamclient.so`, 4 in `steamui.so`), x64 31 of 36 (27 in `steamclient.so`, 4 in `steamui.so`). The x64 gap on the client side is `CUtlBufferEnsureCapacity`: its x64 body is byte-identical to several sibling `CUtlBuffer`/`CUtlMemory` instantiations after masking, so a unique anchor has not been found yet.

Windows reference names and RVAs for the matching build come from the pattern TOMLs published at github.com/huanyuejue/steam-monitor.

## steamclient.so

- [x] **CloseAppCloud**. Verified at 0x1B63770: same app-id exclusions (7, 760, 764, 241100), `m_mapAppCloudEnabled` RB-tree lookup and `ignoreexternalfiles`/`hidecloudui` launch-option gating as the named Windows function (RVA 0xA67320). 0x1B55910 is only the type dumper. Anchor added.
- [ ] **DepotLicenseGate**. Windows reference (RVA 0x9FDA30) walks the mounted depot list (80-byte entries, flag 0x4000) and cross-checks a package license against each depot id. No strings in either binary, so the Linux twin was not located yet.
- [x] **CUtlBufferEnsureCapacity**. Anchored at 0x3225BF0 in both x32 configs. The x64 twin was not pinned: the x64 `CUtlBuffer::EnsureCapacity` body matches the masked bodies of the other `CUtlBuffer` instantiations, and the allocation line differs from the x32 build. Needs a hand-built pattern that keeps the distinguishing immediates.
- [x] **GetPackageInfo**. Verified at 0x1170EB0: RB-tree find-or-create of `CPackageInfo` in the package cache (ctor 0x116E300), insert, dirty flag, and optional handle update. Matches the named Windows function at the same build (RVA 0x4DF9F0) field for field modulo 32/64-bit layout. Anchor added.
- [x] **GetPipeClient**. Verified at 0x1C48360: pipe-map lookup by `HSteamPipe` with handle validation, in `ipcclient.cpp`. The earlier `GetServerPipe` label was wrong; 0x1C40C80/0x1C40D20 are callback register/unregister and 0x1C40EB0 is `BIsValidHSteamPipe`. Logic matches the named Windows function (RVA 0x8C50B0) exactly. Anchor added.
- [x] **LoadDepotDecryptionKey**. Verified at 0x1AA3E00: formats `Software\Valve\Steam\Depots\%u\DecryptionKey` and reads the registry value into the key buffer (0x1AA3EC0 is the matching writer). The old 0x12E7EA0 lead was `CCMInterface::BYieldingTryCMConnection`. Anchor added to both configs.
- [x] **LoadPackage**. Verified at 0x11793B0: deserializes one `CPackageInfo` from the packageinfo.vdf keyvalues (package id, CLN, app ids, depot ids, micro items). Same unique `Corrupt data in buffer for package %u, CLN %u` string and the `item.m_unAppItemID != -1` assert at appdatacache.cpp:4534 as the named Windows function (RVA 0x4DAC90). Anchor added.
- [x] **PchMsgNameFromEMsg**. Verified at 0x2885020: lazy message-map singleton, `GetMessageFlags` VPROF scope, returns the name at msg+16 or `Unknown`. The siblings 0x2885180/0x28852E0/0x2885440 are other accessors. Matches the named Windows function (RVA 0xD4C460). Anchor added.
- [x] **ProcessPendingLicenseUpdates**. Verified at 0x1A963F0: it drains `m_vecPendingLicenses` (`CUser+0x1C90`, swapped out at the end of the function), calls `MarkLicenseAsChanged` (0x1A8F010, which walks `m_mapPackageLicensesChanged` at `CUser+0x1B04`) for every queued package id, and refreshes the app info cache. Anchor added to `config/stable.json` and `config/beta.json`.

## steamui.so

- [ ] **CSteamUIAppControllerRunFrame**. No scope string. May be inlined into the UI loop.
- [ ] **GetTopManager**. Tiny singleton getter; likely inlined.
- [x] **LoadModuleWithPath**. Verified at 0x2589190: builds the module path (absolute or relative to the bin dir), appends the platform extension, calls `dlmopen`, and keeps a `{module, refcount}` vector. Same `interface.cpp:493` assert as the named Windows function (RVA 0x8DD870). Anchor added.
- [ ] **RepeatedFieldUint32_Add**. Protobuf template, likely inlined at call sites.

## Claiming one

1. Decompile candidates in IDA and show the behavior that matches the name. Do not guess from call order.
2. Build a signature: `dump --aob-len 512`, keep the function bytes, replace displacements, 4+ byte immediates and branch targets with `??`.
3. Verify with a temp config: the anchor must resolve to exactly one function, the one you proved.
4. Add the entry to the configs for that channel and architecture (`stable-x32`, `stable-x64`, `beta-x32`, `beta-x64`), then tick the item here. Hex anchors are architecture-specific: prove and build them separately for x32 and x64.
5. If the function is inlined or absent, remove it from the "missing" list and record that in the PR instead of adding a fake anchor.
