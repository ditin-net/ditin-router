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
4. Address lookups (`dns.Client.Lookup`) wait at most 50 ms for AAAA once A has answers
   (RFC 8305 Resolution Delay) and at most 1 s for A once AAAA has answers; a family left
   unanswered is not waited for again for the same name for 1 minute. The Windows `local`
   server uses only the DNS servers of the monitor's default interface (some home routers never
   answer AAAA; a VPN's DNS server is not reachable through the default interface). Limits:
   `Router.lookupWithRules` (non-legacy DNS rules) still waits for both families; with
   `route.default_interface` set, or a default interface without a gateway (some built-in
   Windows VPNs), DNS servers may not match the dialer's interface.
5. The Linux process searcher finds a socket's owner without reading every fd of every process
   for each new connection: it checks the processes that recently owned a looked-up socket, then
   `/proc` newest pid first, and stops at the first holder (a socket shared by a parent and its
   child belongs to the parent). About 36 ms → 2 ms per new connection on a desktop with ~8,000
   open fds.
6. Upstream CI workflows removed; `.github/workflows/ditin.yml` builds and tests the two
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
