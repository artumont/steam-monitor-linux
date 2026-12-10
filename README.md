# steam-monitor-linux

Tracks Steam Linux client functions across updates by resolving anchors against `steamclient.so` and `steamui.so`.

## Usage

```sh
cargo run --release -- -c config/stable-x32.json fetch   [-p bins_steamrt64] [-d tmp]
cargo run --release -- -c config/stable-x32.json version
cargo run --release -- -c config/stable-x32.json resolve [-b tmp/steamclient.so] [-o out.json]
cargo run --release -- -c config/stable-x32.json dump    [-d tmp] [-o output] [--aob-len 32]
```

- `fetch`: downloads the manifest package and extracts only the binaries named in `binary_anchors`.
- `version`: prints the manifest version without downloading the package.
- `resolve`: maps anchors to functions, prints `name = address (site, offset)` and a wildcarded AOB, optionally writes JSON.
- `dump`: writes every function of each configured binary with its signature.

## Config

```json
{
  "manifest_url": "https://client-update.akamai.steamstatic.com/steam_client_steamrt64",
  "package": "bins_steamrt_steamrt64",
  "subdir": "steamrt64",
  "binary_anchors": {
    "steamclient.so": [
      { "function_name": "SpawnProcess", "anchor_value": "str:SpawnProcessInternal" },
      {
        "function_name": "GetAppIDForCurrentPipe",
        "anchor_value": "hex:8B 4C 24 ?? 8B 81 ?? ?? ?? ??",
        "offset": 0
      }
    ]
  }
}
```

- `package`: manifest package that holds the binaries. Defaults to `bins_steamrt64`.
- `subdir`: directory inside that package zip, e.g. `steamrt64` or `ubuntu12_32`. Needed when the zip holds more than one architecture.
- `str:` literal text, `hex:` bytes with `??` wildcards, `rva:` a 4-byte little-endian value.
- `offset`: optional signed delta applied to the hit before resolving the function.
- An anchor resolves to the function that contains the hit, or the function that references the string.

## Architectures

Each channel has two configs, one per binary architecture:

| Config | Package | Subdir | Binaries |
|---|---|---|---|
| `stable-x32.json`, `beta-x32.json` | `bins_steamrt64` | `ubuntu12_32` | i386 `steamclient.so`, `steamui.so` |
| `stable-x64.json`, `beta-x64.json` | `bins_steamrt_steamrt64` | `steamrt64` | x86-64 `steamclient.so`, `steamui.so` |

The x32 and x64 builds are different code, so `hex:` anchors do not transfer between them. String anchors usually do. Every anchor is verified against its own channel and architecture.

## Resolution

- Function starts come from `.eh_frame_hdr`.
- x86-64 data references are found as `rip + disp32`.
- i386 PIC string references are found as `got + disp32`, for any GOT-carrying register.
- AOBs mask memory displacements, immediates of 4+ bytes and relative branch targets, and stop at the next function start.

## Adding a config

1. Copy an existing config for that channel and architecture and set `manifest_url`, `package` and `subdir` as above. Beta uses `https://client-update.akamai.steamstatic.com/steam_client_publicbeta_steamrt64`.
2. List every binary the job needs under `binary_anchors`. `fetch` extracts exactly those files from the package, from `subdir` when set.
3. Add one entry per function:
   - `str:` for a log, assert or VPROF string the function references.
   - `hex:` for bytes with `??` wildcards, usually 32 to 64 bytes from the function start. Generate them from the same architecture: `dump` prints masked signatures.
   - `rva:` only when the anchor is a 4-byte little-endian RVA.
   - `offset` when the hit sits inside the function; keep `0` for signatures taken at the start.
4. Verify locally:

```sh
cargo run --release -- -c config/name.json fetch -d tmp
cargo run --release -- -c config/name.json resolve -b tmp/steamclient.so
```

An anchor must resolve to one function. If it returns several, get a longer `hex:` pattern from `dump`. Some x64 families (for example the `IClientConfigStore` getters) differ only in masked immediates, so those patterns have to keep the method's magic constant unmasked.

Every `config/*.json` is picked up by CI automatically, runs in its own matrix job and publishes to `output/<name>/`. A run skips a channel only when `output/<name>/latest.json` matches both the manifest version and the config hash, so editing a config forces a rescan of that version. Adding another platform later only needs a new config with its own `manifest_url`, plus resolver support for that binary format.

## Contributing

Missing targets are tracked in [TODO.md](TODO.md). Take one, prove the address, add a verified anchor.

Checks before a PR:

```sh
cargo fmt --check
cargo test
cargo run --release -- -c config/stable.json fetch -d tmp
cargo run --release -- -c config/stable.json resolve -b tmp/steamclient.so
```

Rules: no guessed addresses, one anchor must resolve to exactly one function, mirror new entries in every config that covers the same binary and architecture, and never commit the database files under `tmp/`.

