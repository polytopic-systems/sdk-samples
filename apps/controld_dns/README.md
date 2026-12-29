# controld_dns

Sends a router's DNS to [Control D](https://controld.com) over TLS (DoT). NCOS itself only does plain DNS, so this
app listens on `127.0.0.1:5354`, the router's DNS server forwards to it, and it keeps one TLS connection to
Control D open. The router is identified by its Resolver ID, not by its WAN address, so it works behind carrier NAT
and needs no dynamic DNS.

## Settings

NCM: System > SDK Data, on the group or on one router. Changes are picked up within 30 seconds.

| Name | Value |
| ---- | ----- |
| `controld_id` | Resolver ID (the bare ID, or the DoH/DoT address from Control D). A router's own value overrides the group's. |
| `controld_id:<System ID>` | Resolver ID for one router, kept in the group's settings, e.g. `controld_id:S700-01`. Beats `controld_id`. |
| `controld_bootstrap` | Control D addresses to connect to, in order. Default `76.76.2.22, 2606:1a40::22, 76.76.10.22`. |
| `controld_bypass` | More domains that never go to Control D, separated by commas. |
| `controld_port` | Local port. Default 5354. |

The app keeps a copy of the last good Resolver ID in its own folder and uses it when the setting is missing
(`id_from` = `saved copy`), because a NetCloud sync can drop SDK Data items. Reinstalling the app may lose the copy.
Set `controld_id` to `off` to stop using Control D. With no ID at all, the app does not listen and the router uses its
normal DNS servers.

## Pointing the router at it

Add two dnsmasq options under `config/dns/dnsmasq_options`: `server=127.0.0.1#5354` and `strict-order`. Keep normal
DNS servers configured: they are the fallback. The app never changes the router's configuration.

The options apply to the DNS server the LANs use. The router's own lookups (NetCloud, the console's `ping`) go to a
second dnsmasq on 127.0.0.1 that ignores them.

## Good to know

- If Control D can't be reached over TLS, queries go to the router's configured DNS servers in **plain DNS** until TLS
  works again. A query that finds a dead connection waits 2 seconds first.
- If the app itself is down, dnsmasq moves to the normal servers only when a client repeats its query, so each lookup
  takes about 1 second more. `start.sh` restarts a crashed service after a second; an app update can take minutes.
- At start the log shows whether the LANs' DNS works with the app down, and opens five sites the way a LAN device would.
- NetCloud and Tailscale names always use the router's own DNS servers. A Control D profile whose default rule is
  "redirect" answers every name with a proxy address, which could otherwise cut off management of the router.
- State and counters: `status/controld_dns` (`tls`, `plain` = fallback, `bypass`, `failed`,
  `router_dns` = whether the LANs' DNS comes here, `last_error`).
- Control D's own `ctrld` was not used: it needs 30 MB or more of memory, too much for an S700.
