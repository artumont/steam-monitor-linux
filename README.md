# steam-monitor-linux

Tracks Steam Linux client functions across updates by resolving anchors against `steamclient.so` and `steamui.so`.

## Usage

```sh
cargo run --release -- -c config/stable.json fetch   [-p bins_steamrt64] [-d tmp]
cargo run --release -- -c config/stable.json version
cargo run --release -- -c config/stable.json resolve [-b tmp/steamclient.so] [-o out.json]
cargo run --release -- -c config/stable.json dump    [-d tmp] [-o output] [--aob-len 32]
```

- `fetch`: downloads the manifest package and extracts only the binaries named in `binary_anchors`.
- `version`: prints the manifest version without downloading the package.
- `resolve`: maps anchors to functions, prints `name = address (site, offset)` and a wildcarded AOB, optionally writes JSON.
- `dump`: writes every function of each configured binary with its signature.

## Config

```json
{
  "manifest_url": "https://client-update.akamai.steamstatic.com/steam_client_steamrt64",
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

- `str:` literal text, `hex:` bytes with `??` wildcards, `rva:` a 4-byte little-endian value.
- `offset`: optional signed delta applied to the hit before resolving the function.
- An anchor resolves to the function that contains the hit, or the function that references the string.

## Resolution

- Function starts come from `.eh_frame_hdr`.
- i386 PIC string references are found as `got + disp32`, for any GOT-carrying register.
- AOBs mask memory displacements, immediates of 4+ bytes and relative branch targets, and stop at the next function start.

