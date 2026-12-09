# Modifications (GPL-3.0 section 5a)

Base: upstream tag `v1.14.8`, commit `b5576563db0e9cd475f2140d40c269e99dab0085`.

| Date | Files | Change |
|---|---|---|
| 2026-12-07 | `option/rule.go`, `option/rule_dns.go`, `option/rule_set.go`, `route/rule/rule_default.go`, `route/rule/rule_dns.go`, `route/rule/rule_headless.go`, `route/rule/rule_set.go`, `route/rule_conds.go`, `common/process/searcher_linux.go`, `route/rule/rule_item_process_id.go` (new), `route/rule/rule_item_process_id_test.go` (new) | `process_id` rule item |
| 2026-12-07 | `adapter/outbound/manager.go`, `experimental/clashapi/server.go`, `experimental/clashapi/replace_outbound.go` (new) | Replace socks / http outbounds at runtime (`PUT /outbounds/{tag}`) |
| 2026-12-07 | `experimental/clashapi/replace_outbound.go`, `experimental/clashapi/replace_outbound_test.go` (new) | Replace accepts only type / server / port / username / password; errors do not echo input |
| 2026-12-07 | `.github/workflows/*` | Upstream workflows removed; `ditin.yml` added |
| 2026-12-07 | `DITIN.md`, `MODIFICATIONS.md` (new) | Notices |
| 2026-12-08 | `dns/transport/exchange_strategy.go`, `dns/transport/fanout_request_test.go` (new) | System resolver (`local`, `dhcp`) queries carry EDNS only when the original query has it |
| 2026-12-09 | `dns/transport/exchange_strategy.go`, `dns/transport/fanout_request_test.go` | That EDNS advertises a fixed 1232-byte size and no client options |
| 2026-12-09 | `dns/client.go`, `dns/client_lookup_test.go` (new) | `Lookup` returns once one address family has answers and the other has not answered within 50 ms (AAAA) / 1 s (A); unanswered families are remembered for 1 minute |
| 2026-12-09 | `dns/transport/local/systemconfig/source_windows.go` | Windows `local` server uses the default interface's DNS servers (all adapters only when it has none) |
| 2026-12-09 | `.github/workflows/ditin.yml` | Tests also run `./dns/` |
| 2026-12-10 | `common/process/searcher_linux.go`, `common/process/searcher_linux_recent_test.go` (new) | Linux process search: recent socket owners first, then `/proc` newest pid first, stopping at the first holder (moving up to a parent that holds the same socket; `exe` read before and after the fds); replaces the per-uid inode map rebuilt for almost every new connection |
