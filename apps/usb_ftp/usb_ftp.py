"""usb_ftp: FTP server for the router's USB drive, reachable only over Tailscale.

The server listens on 127.0.0.1 only, so nothing on the LAN or WAN can reach it and no
zone-firewall rule is needed. The tailscale app (same router) runs tailscaled in userspace
mode; this app asks it to forward its tailnet TCP ports to 127.0.0.1 with `tailscale serve`.

Settings (NCM: system > sdk > appdata):
  ftp_password   required; the app idles until it is set
  ftp_user       login name (default "usb")
  ftp_write      "1" allows upload/rename/delete (default: read-only)
  ftp_port       control port (default 2121); passive data ports are the next 8
"""
import glob
import json
import os
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cs  # noqa: E402

MEDIA = '/var/media'
PASSIVE_COUNT = 8


try:
    import syslog
    syslog.openlog('usb_ftp', 0, syslog.LOG_USER)
except ImportError:  # not on the router
    syslog = None


def log(msg):
    # The router does not keep an app's stdout; syslog lines show up in its log.
    if syslog:
        syslog.syslog(syslog.LOG_NOTICE, str(msg))
    cs.log('usb_ftp: %s' % msg)


class Tailscale:
    """Drives the tailscale app's CLI through its tailscaled socket."""

    def __init__(self):
        self.sock = None
        self.cli = None

    def find(self):
        here = os.path.dirname(os.path.abspath(__file__))
        roots = [os.path.dirname(here), os.path.dirname(os.path.dirname(here))]
        for root in roots:
            for sock in glob.glob(os.path.join(root, '*', 'tailscaled.sock')) + \
                    glob.glob(os.path.join(root, '*', '*', 'tailscaled.sock')):
                d = os.path.dirname(sock)
                clis = [c for c in glob.glob(os.path.join(d, 'tailscale_*')) if os.access(c, os.X_OK)]
                if clis:
                    self.sock, self.cli = sock, clis[0]
                    return True
        return False

    def run(self, *args, timeout=20):
        env = dict(os.environ, HOME=os.path.dirname(self.sock))
        try:
            p = subprocess.run([self.cli, '--socket', self.sock] + list(args), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
            return p.returncode, p.stdout.decode(errors='replace').strip()
        except subprocess.TimeoutExpired:
            return -1, 'timed out (tailscale may be waiting for Serve to be enabled on the tailnet)'
        except OSError as e:
            return -1, str(e)

    def ip4(self):
        rc, out = self.run('ip', '-4')
        return out.splitlines()[0].strip() if rc == 0 and out else None

    def served_ports(self):
        rc, out = self.run('serve', 'status', '--json')
        if rc != 0:
            return set()
        try:
            tcp = (json.loads(out or '{}') or {}).get('TCP') or {}
            return {int(p) for p in tcp}
        except ValueError:
            return set()

    def serve(self, port):
        return self.run('serve', '--bg', '--yes', '--tcp=%d' % port, 'tcp://127.0.0.1:%d' % port)

    def unserve(self, port):
        return self.run('serve', '--tcp=%d' % port, 'off')


def keep_served(ts, ports, ready):
    """Find the tailscale app, then keep our ports forwarded (its state can be lost on app updates)."""
    warned = False
    while True:
        if not ts.sock or not os.path.exists(ts.sock):
            if not ts.find():
                if not warned:
                    log('tailscale app not found yet (looked for tailscaled.sock next to this app); retrying')
                    warned = True
                time.sleep(15)
                continue
            log('using tailscale at %s' % os.path.dirname(ts.sock))
        missing = [p for p in ports if p not in ts.served_ports()]
        for p in missing:
            rc, out = ts.serve(p)
            if rc != 0:
                log('tailscale serve tcp %d failed (%s): %s' % (p, rc, out[:400]))
        if missing and not [p for p in ports if p not in ts.served_ports()]:
            log('tailnet ports %s forwarded to 127.0.0.1 (ftp://%s:%d)' % (
                ','.join(map(str, missing)), ts.ip4() or 'this-router', ports[0]))
        ready.set()
        time.sleep(60)


def wait_for_settings():
    while True:
        pw = cs.appdata('ftp_password')
        if pw:
            return pw
        log('ftp_password is not set in appdata; waiting')
        time.sleep(60)


def describe_media():
    try:
        with open('/proc/mounts') as m:
            for line in m:
                if '/dev/sd' in line or 'media' in line or 'usb' in line:
                    log('mount: %s' % line.strip())
    except OSError as e:
        log('cannot read /proc/mounts: %s' % e)
    log('running as uid %d groups %s' % (os.getuid(), os.getgroups()))
    try:
        with open('/proc/partitions') as m:
            log('partitions: %s' % ' | '.join(l.strip() for l in m if 'sd' in l))
    except OSError as e:
        log('cannot read /proc/partitions: %s' % e)
    for dev in sorted(glob.glob('/dev/sd*')):
        try:
            st = os.stat(dev)
            info = 'mode %o uid %d gid %d' % (st.st_mode & 0o7777, st.st_uid, st.st_gid)
        except OSError as e:
            info = 'stat failed: %s' % e
        try:
            with open(dev, 'rb') as f:
                boot = f.read(512)
            info += '; readable, sig %s, fs %r' % (boot[510:512].hex(), boot[82:90])
        except OSError as e:
            info += '; not readable: %s' % e
        log('%s: %s' % (dev, info))
    if not os.path.isdir(MEDIA):
        log('%s is missing: no USB drive mounted' % MEDIA)
        return
    try:
        names = sorted(os.listdir(MEDIA))
        log('%s has %d entries: %s' % (MEDIA, len(names), ', '.join(names[:20])))
        for n in names[:5]:
            pth = os.path.join(MEDIA, n)
            if os.path.isdir(pth):
                log('%s/: %s' % (n, ', '.join(sorted(os.listdir(pth))[:20])))
    except OSError as e:
        log('cannot list %s: %s' % (MEDIA, e))


def media_mounted():
    """True only when a drive is mounted exactly at MEDIA (never serve the router's own folders)."""
    try:
        with open('/proc/mounts') as m:
            return any(line.split()[1] == MEDIA for line in m if len(line.split()) > 1)
    except OSError:
        return False


def wait_for_media():
    warned = False
    while not media_mounted():
        if not warned:
            log('no USB drive mounted at %s; FTP stays off until one is plugged in' % MEDIA)
            warned = True
        time.sleep(15)


def watch_media(stop):
    """Shut the server down if the drive goes away; the router restarts the app (restart = true)."""
    while True:
        time.sleep(10)
        if not media_mounted():
            log('USB drive removed; stopping FTP')
            stop()


def main():
    password = wait_for_settings()
    wait_for_media()
    user = cs.appdata('ftp_user') or 'usb'
    write = str(cs.appdata('ftp_write') or '') == '1'
    port = int(cs.appdata('ftp_port') or 2121)
    passive = list(range(port + 1, port + 1 + PASSIVE_COUNT))
    describe_media()

    ts = Tailscale()
    ready = threading.Event()
    threading.Thread(target=keep_served, args=(ts, [port] + passive, ready), daemon=True).start()

    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer

    auth = DummyAuthorizer()
    auth.add_user(user, password, MEDIA,
                  perm='elradfmwM' if write else 'elr')
    # The router never unmounts the drive, and Linux keeps new writes in memory for a while: a drive
    # pulled soon after an upload showed the file as 0 bytes on Windows. Flush to the drive right
    # after each upload, and every few seconds after any other change (delete, rename, mkdir).
    dirty = threading.Event()

    def flush_loop():
        while True:
            dirty.wait()
            time.sleep(2)
            dirty.clear()
            os.sync()

    os.sync()  # anything an older version left unwritten
    if write:
        threading.Thread(target=flush_loop, daemon=True).start()

    class Handler(FTPHandler):
        def on_file_received(self, file):
            os.sync()
            log('received %s (%d bytes), written to the drive' % (
                os.path.relpath(file, MEDIA), os.path.getsize(file)))

        def on_incomplete_file_received(self, file):
            os.sync()
            log('incomplete upload kept: %s' % os.path.relpath(file, MEDIA))

        def process_command(self, cmd, *args, **kwargs):
            r = FTPHandler.process_command(self, cmd, *args, **kwargs)
            if cmd in ('DELE', 'RNTO', 'MKD', 'RMD', 'SITE CHMOD', 'MFMT'):
                dirty.set()
            return r

    handler = Handler
    handler.authorizer = auth
    handler.banner = 'usb_ftp ready'
    handler.passive_ports = passive
    handler.permit_foreign_addresses = False
    ready.wait(60)
    if ts.sock:
        handler.masquerade_address = ts.ip4()

    server = FTPServer(('127.0.0.1', port), handler)
    server.max_cons = 16
    server.max_cons_per_ip = 8

    def stop(*_):
        log('stopping')
        os.sync()
        if ts.sock:
            for p in [port] + passive:
                ts.unserve(p)
        server.close_all()
        sys.exit(0)

    def drive_gone():
        os.sync()
        if ts.sock:
            for p in [port] + passive:
                ts.unserve(p)
        os._exit(0)  # from a thread: end the whole app; the router starts it again and it waits

    signal.signal(signal.SIGTERM, stop)
    threading.Thread(target=watch_media, args=(drive_gone,), daemon=True).start()
    log('serving %s as user %s (%s) on 127.0.0.1:%d, passive %d-%d' % (
        MEDIA, user, 'read-write' if write else 'read-only', port, passive[0], passive[-1]))
    server.serve_forever()


if __name__ == '__main__':
    try:
        main()
    except Exception as e:  # noqa: BLE001
        log('crashed: %r' % e)
        raise
