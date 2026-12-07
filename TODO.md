# Missing functions

Targets from the Windows pattern set with no verified Linux anchor yet. Pick one, prove the address, add it to the configs.

Current coverage: 22 of 36 (16 in `steamclient.so`, 6 in `steamui.so`).

## steamclient.so

- [ ] **CloseAppCloud**. No marker string. `m_mapAppCloudEnabled` and `m_setAppCloudSyncInhibit` both reference 0x1B55910, a cloud sync manager function; identity unproven.
- [ ] **DepotLicenseGate**. No strings at all. May not exist as out-of-line code in this build.
- [ ] **GetAppDataFromAppInfo**. `appdatacache.cpp`. Functions that reference the file: 0x1166FA0, 0x1168010, 0x11698A0, 0x1169C50, 0x1169DD0. Start from callers of `GetOrAddAppData` 0x1171C10.
- [ ] **GetPackageInfo**. Only reference to `Corrupt data in buffer for package %u` is 0x11793B0; its body does not show package-field parsing yet.
- [ ] **GetPipeClient**. No out-of-line getter found. 0x1C48360 is `GetServerPipe`. Candidate inlined lookups at 0x1C40C80, 0x1C40D20, 0x1C40EB0.
- [ ] **LoadDepotDecryptionKey**. The old lead 0x12E7EA0 is `CCMInterface::BYieldingTryCMConnection`, not this. The Windows pattern shares its RVA with `ConfigStoreGetBinary`, so that entry is suspect.
- [ ] **LoadPackage**. License cache loader 0x1A970E0, `SaveLicensesToDisk` 0x1A96DA0.
- [ ] **MarkLicenseAsChanged**. `user.cpp`. Functions that reference the file: 0x1A8ECF0, 0x1A92C70, 0x1A92FE0, 0x1A93210, 0x1A955A0.
- [ ] **PchMsgNameFromEMsg**. `enum_names.cpp` only has EResult (0x2788800) and EPlatform (0x2788B60) mappers. Message name getters are VPROF-scoped `GetMessageFlags`: 0x2885020, 0x2885180, 0x28852E0, 0x2885440. Likely inlined or absent.
- [ ] **ProcessPendingLicenseUpdates**. `user.cpp` license machinery; older build had `BUpdateLicenses` at 0x1A963F0.

## steamui.so

- [ ] **CSteamUIAppControllerRunFrame**. No scope string. May be inlined into the UI loop.
- [ ] **GetTopManager**. Tiny singleton getter; likely inlined.
- [ ] **LoadModuleWithPath**. `dlopen` import slot 0x29209F4. Find the wrapper that takes a full path.
- [ ] **RepeatedFieldUint32_Add**. Protobuf template, likely inlined at call sites.

## Claiming one

1. Decompile candidates in IDA and show the behavior that matches the name. Do not guess from call order.
2. Build a signature: `dump --aob-len 512`, keep the function bytes, replace displacements, 4+ byte immediates and branch targets with `??`.
3. Verify with a temp config: the anchor must resolve to exactly one function, the one you proved.
4. Add the entry to `config/stable.json` and mirror it in `config/beta.json`, then tick the item here.
5. If the function is inlined or absent, remove it from the "missing" list and record that in the PR instead of adding a fake anchor.
