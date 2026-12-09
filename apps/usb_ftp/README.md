# usb_ftp

FTP server for the router's USB drive, reachable **only over Tailscale**.

- Listens on `127.0.0.1:2121` only, so nothing on the LAN or WAN can reach it and no zone-firewall rule is needed.
- Needs the `tailscale` app on the same router. `usb_ftp` finds its `tailscaled.sock` and runs
  `tailscale serve --tcp` for the control port and 8 passive ports (2121-2129), re-applying it every minute.
- Serves `/var/media` (NCOS mounts the drive's **first** partition there). Use a single FAT32 partition with a
  Master Boot Record; Mac GUID-formatted drives put an empty EFI partition first and look empty.
- Logs to syslog (the router does not keep app stdout).

## Settings (system > sdk > appdata)

| name | default | |
|---|---|---|
| `ftp_password` | (required) | the app waits until it is set |
| `ftp_user` | `usb` | |
| `ftp_write` | off | `1` allows upload, rename, delete |
| `ftp_port` | `2121` | passive ports are the next 8 |

Connect with any FTP client to `ftp://<router tailnet IP>:2121`.

Bundles pyftpdlib 1.5.2 (MIT, see `pyftpdlib/LICENSE`) and `asyncore`/`asynchat` from cradlepoint/sdk-samples `apps/ftp_server`.
