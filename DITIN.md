# ditin-router

`ditin-router` is a modified version of the program published at
<https://github.com/SagerNet/sing-box> (Copyright (C) 2022 by nekohasekai), based on
tag `v1.14.8` (commit `b5576563db0e9cd475f2140d40c269e99dab0085`).

It is **not** the original program, is not affiliated with or endorsed by its authors,
and is distributed under a different name as required by the additional term in
[`LICENSE`](LICENSE). Licence: GNU General Public License v3.0 or later, same as the
original; see `LICENSE`.

It is the routing core used by the "Ditin cho máy tính" desktop app (per-app and
whole-machine proxy routing). The app talks to it only through its configuration file
and local controller API, as a separate program.

## Changes from the original

See [`MODIFICATIONS.md`](MODIFICATIONS.md) for the list of modified files and dates.
In short:

1. `process_id` rule item (route rules, DNS rules, headless rule-sets); the Linux process
   searcher records the PID.
2. `PUT /outbounds/{tag}` on the controller API replaces a `socks` / `http` outbound while
   running, so routing rules can stay fixed while upstream proxies change.
3. The `local` / `dhcp` DNS servers add EDNS to a query only when the original query has it
   (some home routers drop queries with an OPT record).
4. Upstream CI workflows removed; `.github/workflows/ditin.yml` builds and tests the two
   platforms we ship (Windows x64, Linux x64).

## Build

```sh
go build -tags with_gvisor,with_clash_api -trimpath \
  -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.8-ditin.1" \
  -o ditin-router ./cmd/sing-box
```

## Following upstream

`main` = upstream release tag + the commits above, rebased onto each new upstream release
we adopt (tag `v<upstream>-ditin.<n>`). Security fixes upstream are picked up within the
next app release.
