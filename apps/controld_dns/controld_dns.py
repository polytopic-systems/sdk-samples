"""controld_dns: DNS over TLS to Control D for a router that can only do plain DNS.

The router's own DNS server (dnsmasq) forwards to this service on 127.0.0.1:5354. The service
keeps one TLS connection to Control D open, and names the router by its Resolver ID, so a
changing or shared WAN address does not matter. If Control D can't be reached over TLS, a query
goes to the router's configured DNS servers in plain DNS, so clients keep working.

Names the router needs to stay manageable (NetCloud, Tailscale) always use the router's own DNS
servers, because a Control D profile can redirect every name to a proxy.

It never changes the router's configuration. See README.md for the two dnsmasq options that
point the router here.

Settings (NCM: System > SDK Data, on the group or on one router):
  controld_id          the Resolver ID (group default, or this router's own)
  controld_id:<name>   the Resolver ID for the router with this System ID; beats controld_id
  controld_bypass      more domains that never go to Control D, separated by commas
  controld_bootstrap   Control D's addresses, IPv4 or IPv6, tried in order (default 76.76.2.22,
                       2606:1a40::22, 76.76.10.22)
  controld_port        local port (default 5354)
The last good ID is kept in the app's folder and used if the setting disappears, because a NetCloud
sync can drop SDK Data. Set controld_id to off to stop. With no ID at all, the service does not
listen and dnsmasq uses its other servers.
"""
import collections
import errno
import os
import random
import re
import select
import socket
import ssl
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cs  # noqa: E402

VERSION = '0.1.5'
BOOTSTRAP = ('76.76.2.22', '2606:1a40::22', '76.76.10.22')
PLAIN = ['76.76.2.102', '76.76.10.102']   # used only if the router lists no DNS servers
BYPASS = ('cradlepointecm.com', 'cradlepoint.com', 'tailscale.com', 'tailscale.io')
TLS_WAIT = 2.0        # seconds to wait for a TLS answer before asking in plain DNS
CONNECT_WAIT = 5.0
GIVE_UP = 6.0         # drop a query after this long
MAX_PENDING = 1000
MAX_CLIENTS = 32
SETTINGS_EVERY = 30
STATUS_EVERY = 30
SITES = ('www.google.com', 'www.wikipedia.org', 'www.apple.com', 'www.reddit.com', 'example.com')
CHECK = '.check.controld-dns-app.com'    # names this app asks the router's DNS server for
SAVED = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'resolver_id')
WANT = (ssl.SSLWantReadError, ssl.SSLWantWriteError)

try:
    import syslog
    syslog.openlog('controld_dns', 0, syslog.LOG_USER)
except ImportError:
    syslog = None


def log(msg):
    if syslog:
        syslog.syslog(syslog.LOG_NOTICE, str(msg))
    if not syslog or os.environ.get('CONTROLD_TEST'):
        print(msg, flush=True)


# ---- settings -------------------------------------------------------------------------------

def parse_id(value):
    """The Resolver ID from a bare ID, a DoH address or a DoT host name; None if it isn't one."""
    v = str(value or '').strip().lower()
    m = re.match(r'^(?:https://)?dns\.controld\.com/([a-z0-9]+)', v) or \
        re.match(r'^([a-z0-9]+)(?:-[a-z0-9-]+)?\.dns\.controld\.com\.?$', v) or \
        re.match(r'^([a-z0-9]{6,32})$', v)
    return m.group(1) if m else None


def pick_id(items, name):
    """(id, where it came from). items is the appdata list."""
    found = {}
    for item in items or []:
        if isinstance(item, dict):
            found[str(item.get('name', '')).strip().lower()] = item.get('value')
    for key in ('controld_id:%s' % str(name or '').strip().lower(), 'controld_id'):
        if key in found:
            off = str(found[key] or '').strip().lower() == 'off'
            return 'off' if off else parse_id(found[key]), key
    return None, None


def remember(rid, source, path=None):
    """Keep the last good ID in a file; hand it back when the setting is missing."""
    path = path or SAVED
    try:
        with open(path) as f:
            saved = parse_id(f.read())
    except (OSError, ValueError):
        saved = None
    if source is None:
        return (saved, 'saved copy') if saved else (None, None)
    if rid in (None, saved):
        return rid, source
    try:
        if rid == 'off':
            if saved:
                os.remove(path)
            return None, source
        with os.fdopen(os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
            f.write(rid)
        os.replace(path + '.new', path)
        log('saved a copy of the Resolver ID')
    except OSError as e:
        log('could not update the saved Resolver ID: %s' % e)
    return (None if rid == 'off' else rid), source


def parse_domains(value):
    return tuple(d.strip('.*').lower() for d in re.split(r'[\s,;]+', str(value or '')) if d.strip('.*'))


def parse_ips(value):
    good = []
    for ip in re.split(r'[\s,;]+', str(value or '')):
        try:
            socket.inet_pton(socket.AF_INET6 if ':' in ip else socket.AF_INET, ip)
            good.append(ip)
        except OSError:
            pass
    return tuple(good)


class Settings:
    def __init__(self):
        self.id = None
        self.source = None
        self.port = 5354
        self.plain = list(PLAIN)
        self.bypass = BYPASS
        self.bootstrap = BOOTSTRAP

    def load(self):
        env = os.environ
        if env.get('CONTROLD_TEST'):
            self.id, self.source = parse_id(env.get('CONTROLD_ID')), 'test'
            self.port = int(env.get('CONTROLD_PORT', 5354))
            self.bypass = BYPASS + parse_domains(env.get('CONTROLD_BYPASS'))
            return
        items = cs.get('config/system/sdk/appdata')
        if not isinstance(items, list):
            return      # the config store did not answer: keep what we have
        self.id, self.source = remember(*pick_id(items, cs.get('config/system/system_id')))
        port = [i.get('value') for i in items if i.get('name') == 'controld_port']
        try:
            self.port = int(port[-1]) if port else 5354
        except (TypeError, ValueError):
            self.port = 5354
        more = [i.get('value') for i in items if i.get('name') == 'controld_bypass']
        self.bypass = BYPASS + (parse_domains(more[-1]) if more else ())
        boot = [i.get('value') for i in items if i.get('name') == 'controld_bootstrap']
        self.bootstrap = parse_ips(boot[-1] if boot else '') or BOOTSTRAP
        servers = cs.get('config/dns/servers')
        ips = [s.get('ip_address') for s in servers or [] if isinstance(s, dict)]
        self.plain = [ip for ip in ips if ip and not ip.startswith('127.')] or list(PLAIN)


# ---- DNS messages ---------------------------------------------------------------------------

def _skip_name(data, pos):
    while True:
        n = data[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0:
            return pos + 2
        pos += n + 1


def question_end(data):
    pos = 12
    for _ in range(struct.unpack('!H', data[4:6])[0]):
        pos = _skip_name(data, pos) + 4
    if pos > len(data):
        raise IndexError
    return pos


def question_name(data):
    labels, pos = [], 12
    while data[pos]:
        labels.append(data[pos + 1:pos + 1 + data[pos]].decode('ascii', 'replace').lower())
        pos += data[pos] + 1
    return '.'.join(labels)


def in_domains(name, domains):
    return any(name == d or name.endswith('.' + d) for d in domains)


def first_address(data):
    """The first IPv4 address in an answer, or None."""
    try:
        pos = question_end(data)
        for _ in range(struct.unpack('!H', data[6:8])[0]):
            pos = _skip_name(data, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
            pos += 10
            if rtype == 1 and rdlen == 4:
                return socket.inet_ntoa(data[pos:pos + 4])
            pos += rdlen
    except (IndexError, struct.error, OSError):
        pass
    return None


def lan_addresses():
    lans = cs.get('config/lan')
    lans = lans.values() if isinstance(lans, dict) else lans or []
    return [n['ip_address'] for n in lans
            if isinstance(n, dict) and n.get('enabled', True) and n.get('ip_address')]


def make_query(name):
    labels = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.'))
    return struct.pack('!6H', random.getrandbits(16), 0x0100, 1, 0, 0, 0) + labels + b'\0\0\1\0\1'


def udp_size(query):
    """How big a UDP answer the client accepts (EDNS size, else 512)."""
    try:
        pos = question_end(query)
        an, ns, ar = struct.unpack('!HHH', query[6:12])
        for _ in range(an + ns + ar):
            pos = _skip_name(query, pos)
            rtype, size, _ttl, rdlen = struct.unpack('!HHIH', query[pos:pos + 10])
            if rtype == 41:
                return max(512, size)
            pos += 10 + rdlen
    except (IndexError, struct.error):
        pass
    return 512


def fit_udp(answer, size):
    """The answer, or a truncated one that makes the client ask again over TCP."""
    if len(answer) <= size:
        return answer
    end = question_end(answer)
    flags = struct.unpack('!H', answer[2:4])[0] | 0x0200
    return answer[:2] + struct.pack('!HHHHH', flags, struct.unpack('!H', answer[4:6])[0], 0, 0, 0) + answer[12:end]


def servfail(query):
    flags = 0x8082 | (struct.unpack('!H', query[2:4])[0] & 0x7900)
    end = question_end(query)
    return query[:2] + struct.pack('!HHHHH', flags, struct.unpack('!H', query[4:6])[0], 0, 0, 0) + query[12:end]


def same_question(a, b):
    try:
        return a[12:question_end(a)].lower() == b[12:question_end(b)].lower()
    except (IndexError, struct.error):
        return False


class Query:
    __slots__ = ('data', 'reply', 'born', 'plain_at', 'plain_tries', 'sent', 'bypass')

    def __init__(self, data, reply, now):
        self.data, self.reply, self.born = data, reply, now
        self.plain_at = now + TLS_WAIT
        self.plain_tries = 0
        self.sent = False
        self.bypass = False


def frames(buf):
    """Take the complete length-prefixed messages off the front of a bytearray."""
    out = []
    while len(buf) >= 2:
        n = (buf[0] << 8) | buf[1]
        if len(buf) < n + 2:
            break
        out.append(bytes(buf[2:n + 2]))
        del buf[:n + 2]
    return out


# ---- the TLS connection to Control D --------------------------------------------------------

def tls_context():
    ctx = ssl.create_default_context()      # checks the certificate and the host name
    if os.environ.get('CONTROLD_TEST_CA'):
        ctx.load_verify_locations(os.environ['CONTROLD_TEST_CA'])
    elif not ctx.cert_store_stats().get('x509_ca'):
        try:
            import certifi
            ctx.load_verify_locations(certifi.where())
        except Exception as e:  # noqa: BLE001
            log('no certificate authorities found (%s); TLS will fail' % e)
    return ctx


class Upstream:
    """One non-blocking TLS connection. state: idle, connecting, handshake, ready."""

    def __init__(self, stats):
        self.stats = stats
        self.ctx = tls_context()
        self.addrs = [(ip, 853) for ip in BOOTSTRAP]
        if os.environ.get('CONTROLD_TEST_UPSTREAM'):
            self.addrs = [(h, int(p)) for h, p in
                          (a.rsplit(':', 1) for a in os.environ['CONTROLD_TEST_UPSTREAM'].split(','))]
        self.n = 0
        self.host = None
        self.sock = None
        self.state = 'idle'
        self.fails = 0
        self.retry_at = 0
        self.deadline = 0
        self.out = bytearray()
        self.inp = bytearray()
        self.want_write = False
        self.last_answer = 0

    def close(self, why=None, now=0, failed=False):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock, self.state, self.want_write = None, 'idle', False
        del self.out[:], self.inp[:]
        if failed:
            self.fails += 1
            self.n = (self.n + 1) % len(self.addrs)
            self.retry_at = now + min(30, 0.5 * 2 ** min(self.fails, 6)) if self.fails > 1 else now
            self.stats['last_error'] = str(why)[:160]
            if self.fails in (2, 10) or self.fails % 100 == 0:
                log('Control D over TLS failed %d times: %s' % (self.fails, why))

    def usable(self, now):
        return self.state != 'idle' or now >= self.retry_at

    def connect(self, now):
        self.deadline = now + CONNECT_WAIT
        try:
            addr = self.addrs[self.n]
            s = socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock, self.state = s, 'connecting'
            err = s.connect_ex(addr)
            if err not in (0, errno.EINPROGRESS):
                raise OSError(err, os.strerror(err))
        except OSError as e:
            self.close(e, now, failed=True)

    def send(self, qid, data, now):
        if self.state == 'idle':
            self.connect(now)
        if self.state == 'idle':
            return False
        msg = struct.pack('!HH', len(data), qid) + data[2:]
        self.out += msg
        if self.state == 'ready':
            self.flush(now)
        return self.state != 'idle'

    def flush(self, now):
        self.want_write = False
        while self.out and self.sock:
            try:
                n = self.sock.send(self.out)
                del self.out[:n]
            except WANT:
                self.want_write = True
                return
            except OSError as e:
                self.close(e, now, failed=True)
                return

    def step(self, now):
        """Do whatever the socket is ready for; return the answers that arrived."""
        got = []
        try:
            if self.state == 'connecting':
                err = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err:
                    raise OSError(err, os.strerror(err))
                self.sock = self.ctx.wrap_socket(self.sock, server_hostname=self.host,
                                                 do_handshake_on_connect=False)
                self.state = 'handshake'
            if self.state == 'handshake':
                self.want_write = False
                try:
                    self.sock.do_handshake()
                except ssl.SSLWantReadError:
                    return got
                except ssl.SSLWantWriteError:
                    self.want_write = True
                    return got
                self.state = 'ready'
                self.stats['connects'] += 1
                if self.fails > 1:
                    log('Control D over TLS is back')
                self.fails = 0
                self.flush(now)
            if self.state == 'ready':
                closed = False
                while True:
                    try:
                        chunk = self.sock.recv(16384)
                    except WANT:
                        break
                    if not chunk:
                        closed = True
                        break
                    self.inp += chunk
                got = frames(self.inp)
                if got:
                    self.last_answer = now
                if closed:
                    self.close()        # normal: the server closes idle connections
                elif self.out:
                    self.flush(now)
        except (OSError, ValueError) as e:     # ssl.SSLError is an OSError
            self.close(e, now, failed=True)
        return got


# ---- the service ----------------------------------------------------------------------------

class Client:
    """A TCP client (dnsmasq asking again after a truncated answer)."""

    def __init__(self, sock, now):
        self.sock, self.inp, self.out, self.seen = sock, bytearray(), bytearray(), now


class Service:
    def __init__(self):
        self.stats = collections.OrderedDict(
            version=VERSION, state='starting', id_from=None, port=None, tls=0, plain=0, bypass=0, failed=0,
            connects=0, router_dns=None, tls_ms=None, last_error=None)
        self.settings = Settings()
        self.up = Upstream(self.stats)
        self.pending = {}
        self.udp = self.tcp = None
        self.bound = None
        self.plain = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.plain.setblocking(False)
        self.clients = {}
        self.said = None
        self.tested = None
        self.check = self.check_name = None
        self.check_seen = set()
        self.dns_info = None
        self.fallback_tested = bool(os.environ.get('CONTROLD_TEST'))

    # listening

    def listen(self, port):
        self.unlisten()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind(('127.0.0.1', port))
            t.bind(('127.0.0.1', port))
            t.listen(16)
        except OSError as e:
            u.close()
            t.close()
            self.stats['last_error'] = 'port %d: %s' % (port, e)
            log('cannot listen on 127.0.0.1:%d: %s' % (port, e))
            return
        u.setblocking(False)
        t.setblocking(False)
        self.udp, self.tcp, self.bound = u, t, port
        log('listening on 127.0.0.1:%d' % port)

    def unlisten(self):
        for s in (self.udp, self.tcp):
            if s:
                s.close()
        self.udp = self.tcp = self.bound = None

    def apply_settings(self, now):
        s = self.settings
        s.load()
        host = '%s.dns.controld.com' % s.id if s.id else None
        if os.environ.get('CONTROLD_TEST_HOST'):
            host = os.environ['CONTROLD_TEST_HOST']
        if not os.environ.get('CONTROLD_TEST_UPSTREAM'):
            addrs = [(ip, 853) for ip in s.bootstrap]
            if addrs != self.up.addrs:
                self.up.close()
                self.up.addrs, self.up.n = addrs, 0
        if host != self.up.host:
            self.up.close()
            self.up.host, self.up.fails, self.up.retry_at = host, 0, 0
            for q in self.pending.values():
                q.sent = False
        if not s.id:
            why = '%s is off or not a valid Resolver ID' % s.source if s.source else 'no controld_id set'
            if why != self.said:
                log(why + '; not listening, so the router uses its other DNS servers')
                self.said = why
            self.unlisten()
            self.stats['last_error'] = why
        else:
            if self.said:
                self.stats['last_error'] = self.said = None
            if self.bound != s.port:
                if not self.fallback_tested:
                    self.fallback_tested = True
                    self.test_fallback()
                    now = time.monotonic()
                self.listen(s.port)
            if self.tested != host:
                self.tested = host
                self.self_test(now)
        self.stats['id_from'], self.stats['port'] = s.source, self.bound

    def test_fallback(self):
        """Once, before listening: do the LANs' DNS servers still answer while this app is down?"""
        for addr in lan_addresses():
            t0 = time.monotonic()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                # A name nobody has cached, so the server has to ask someone. Repeated like a real
                # client would: dnsmasq moves on to its next server only when it is asked again.
                query = make_query('t%08x.example.com' % random.getrandbits(32))
                for tries in range(1, 5):
                    try:
                        sock.sendto(query, (addr, 53))
                        result = 'rcode %d on try %d' % (sock.recv(4096)[3] & 15, tries)
                        break
                    except OSError as e:
                        result = 'FAILED: %s' % e
            log('with this app down, the DNS server on %s answers: %s in %d ms' % (
                addr, result, (time.monotonic() - t0) * 1000))

    def visit(self, server, name):
        """Look a site up the way a LAN device does, open it, and check its own certificate."""
        t0 = time.monotonic()
        ip = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(3)
                query = make_query(name)
                for _ in range(3):
                    sock.sendto(query, server)
                    try:
                        ip = first_address(sock.recv(4096))
                        break
                    except socket.timeout:
                        pass
            if not ip:
                raise OSError('no address')
            body = b''
            with socket.create_connection((ip, 443), 8) as raw, \
                    self.up.ctx.wrap_socket(raw, server_hostname=name) as sock:
                sock.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n'
                              'Accept: text/html\r\nConnection: close\r\n\r\n' % name).encode())
                while len(body) < 65536:
                    chunk = sock.recv(16384)
                    if not chunk:
                        break
                    body += chunk
                    if b'</title>' in body:
                        break
        except (OSError, ValueError) as e:
            log('visit %s at %s: FAILED: %s' % (name, ip, e))
            return False
        title = re.search(rb'<title[^>]*>([^<]{0,60})', body)
        log('visit %s at %s: %s, "%s", %d ms' % (
            name, ip, body.split(b'\r\n')[0].decode('latin-1')[:40],
            title.group(1).decode('utf-8', 'replace').strip() if title else '',
            (time.monotonic() - t0) * 1000))
        return True

    def visit_sites(self):
        lans = [] if os.environ.get('CONTROLD_TEST') else lan_addresses()
        server = (lans[0], 53) if lans else ('127.0.0.1', self.bound)
        for _ in range(10):     # after a reboot the WAN may not be up yet
            if any([self.visit(server, name) for name in SITES]):
                return
            time.sleep(20)

    def self_test(self, now):
        """One query of our own, so the log and status show whether Control D answers."""
        before = self.stats['tls']

        def reply(data):
            how = 'over TLS' if self.stats['tls'] > before else 'only in plain DNS'
            log('self-test: %s (rcode %d)' % (
                'no answer' if data[3] & 15 == 2 else 'Control D answered ' + how, data[3] & 15))
        self.ask(make_query('controld.com'), reply, now)
        threading.Thread(target=self.visit_sites, daemon=True).start()

    def check_router(self):
        """Does the router's DNS server send queries here? Ask it for a name only we know."""
        if self.check:
            # The router's own lookups use another server (127.0.0.1) that never comes here.
            here = [a for a in self.check_addrs if a in self.check_seen]
            state = 'uses this app' if len(here) == len(self.check_addrs) else \
                'uses this app only on ' + ', '.join(here) if here else 'does not use this app'
            if state != self.stats['router_dns']:
                log("the LANs' DNS %s" % state)
            self.stats['router_dns'] = state
            self.check.close()
            self.check = None
        if not self.bound or os.environ.get('CONTROLD_TEST'):
            return
        self.check_addrs = lan_addresses()[:10]
        self.check_name = '%08x' % random.getrandbits(32)
        self.check_seen = set()
        self.check = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.check.setblocking(False)
        for i, addr in enumerate(self.check_addrs):
            try:
                self.check.sendto(make_query('n%d-%s%s' % (i, self.check_name, CHECK)), (addr, 53))
            except OSError as e:
                log('cannot ask the DNS server at %s: %s' % (addr, e))
        self.log_dns_server()

    def is_check(self, name):
        m = re.match(r'^n(\d)-([0-9a-f]{8})' + re.escape(CHECK) + '$', name)
        if m and m.group(2) == self.check_name and int(m.group(1)) < len(self.check_addrs):
            self.check_seen.add(self.check_addrs[int(m.group(1))])
        return bool(m)

    def log_dns_server(self):
        """Log how the router's dnsmasq picks its servers, when that changes."""
        out = []
        files = {'/etc/resolv.conf'}
        for pid in os.listdir('/proc') if os.path.isdir('/proc') else []:
            try:
                with open('/proc/%s/cmdline' % pid, 'rb') as f:
                    args = f.read().decode('utf-8', 'replace').split('\0')
            except (OSError, ValueError):
                continue
            if 'dnsmasq' in os.path.basename(args[0]):
                out.append('run: ' + ' '.join(args).strip()[:300])
                for a in args:
                    m = re.match(r'^(?:--conf-file=|-C|--resolv-file=|-r)?(/.+)$', a)
                    if m:
                        files.add(m.group(1))
        for path in sorted(files):
            try:
                with open(path) as f:
                    text = f.read(65536)
            except (OSError, UnicodeDecodeError) as e:
                out.append('%s: %s' % (path, e.__class__.__name__))
                continue
            keep = [x.strip() for x in text.splitlines()
                    if re.match(r'^\s*(server|nameserver|resolv|no-resolv|strict|all-servers|conf-)', x)]
            if keep:
                out.append('%s: %s' % (path, ' | '.join(keep)[:400]))
        if out != self.dns_info:
            self.dns_info = out
            for line in out:
                log('router DNS server: ' + line)

    # queries

    def ask(self, data, reply, now):
        if len(data) < 12 or data[2] & 0x80:
            return
        try:
            question_end(data)
            name = question_name(data)
        except (IndexError, struct.error):
            return
        if self.is_check(name):
            reply(servfail(data)[:3] + b'\x83' + servfail(data)[4:])     # NXDOMAIN
            return
        if len(self.pending) >= MAX_PENDING:
            self.stats['failed'] += 1
            reply(servfail(data))
            return
        qid = random.getrandbits(16)
        while qid in self.pending:
            qid = random.getrandbits(16)
        q = self.pending[qid] = Query(data, reply, now)
        if in_domains(name, self.settings.bypass):
            q.bypass, q.plain_at = True, now
        else:
            self.try_tls(qid, q, now)

    def try_tls(self, qid, q, now):
        if self.up.usable(now) and self.up.send(qid, q.data, now):
            q.sent = True
        else:
            q.plain_at = now

    def ask_plain(self, qid, q, now):
        servers = self.settings.plain
        port = int(os.environ.get('CONTROLD_TEST_PLAIN_PORT', 53))
        for i in range(len(servers)):
            ip = servers[(q.plain_tries + i) % len(servers)]
            try:
                self.plain.sendto(struct.pack('!H', qid) + q.data[2:], (ip, port))
                break
            except OSError as e:
                self.stats['last_error'] = 'plain DNS: %s' % e
        q.plain_tries += 1
        q.plain_at = now + 1.5

    def answer(self, data, kind, now):
        if len(data) < 12:
            return
        qid = struct.unpack('!H', data[:2])[0]
        q = self.pending.get(qid)
        if not q or not same_question(q.data, data):
            return
        del self.pending[qid]
        self.stats['bypass' if q.bypass else kind] += 1
        if kind == 'tls':
            ms = (now - q.born) * 1000
            old = self.stats['tls_ms']
            self.stats['tls_ms'] = int(ms if old is None else old * 0.8 + ms * 0.2)
        q.reply(q.data[:2] + data[2:])

    def udp_reply(self, addr, size):
        def reply(data):
            try:
                self.udp.sendto(fit_udp(data, size), addr)
            except (OSError, AttributeError, IndexError):
                pass
        return reply

    def tcp_reply(self, client):
        def reply(data):
            if client.sock.fileno() >= 0:
                client.out += struct.pack('!H', len(data)) + data
                self.flush_client(client)
        return reply

    def flush_client(self, c):
        try:
            while c.out:
                del c.out[:c.sock.send(c.out)]
        except BlockingIOError:
            pass
        except OSError:
            self.drop_client(c)

    def drop_client(self, c):
        self.clients.pop(c.sock.fileno(), None)
        c.sock.close()

    def timers(self, now):
        up = self.up
        if up.state in ('connecting', 'handshake') and now > up.deadline:
            up.close('timed out connecting to %s' % up.addrs[up.n][0], now, failed=True)
        for qid, q in list(self.pending.items()):
            if now - q.born > GIVE_UP:
                del self.pending[qid]
                self.stats['failed'] += 1
                q.reply(servfail(q.data))
                continue
            if up.state == 'idle' and q.sent and not q.plain_tries:
                q.sent = False          # the connection went away: ask again on a new one
                self.try_tls(qid, q, now)
            if now >= q.plain_at:
                if q.sent and not q.plain_tries and up.state == 'ready' and up.last_answer < q.born:
                    # Sent but nothing came back since: the connection is dead (the WAN changed).
                    up.close('no answer in %.0f s' % TLS_WAIT, now, failed=True)
                self.ask_plain(qid, q, now)
        for c in list(self.clients.values()):
            if now - c.seen > 15:
                self.drop_client(c)

    def report(self):
        if self.up.state == 'ready' or (self.up.fails == 0 and self.bound):
            state = 'ok'
        else:
            state = 'plain DNS (TLS is failing)' if self.bound else 'off'
        self.stats['state'] = state
        body = dict(self.stats, uptime=int(time.monotonic() - self.started))
        if os.environ.get('CONTROLD_TEST'):
            import json
            print('status ' + json.dumps(body), flush=True)
        else:
            cs.put('status/controld_dns', body)

    def run(self):
        self.started = now = time.monotonic()
        next_settings = next_status = 0
        test = bool(os.environ.get('CONTROLD_TEST'))
        while True:
            if now >= next_settings:
                self.apply_settings(now)
                now = time.monotonic()
                next_settings = now + SETTINGS_EVERY
            if now >= next_status:
                self.check_router()
                self.report()
                next_status = now + (1 if test else STATUS_EVERY)
            self.timers(now)
            up = self.up
            rd = [self.plain] + [c.sock for c in self.clients.values()]
            wr = [c.sock for c in self.clients.values() if c.out]
            if self.udp:
                rd += [self.udp, self.tcp]
            if up.sock:
                if up.state == 'connecting':
                    wr.append(up.sock)
                else:
                    rd.append(up.sock)
                    if up.want_write:
                        wr.append(up.sock)
            wait = 0.1 if self.pending or up.state in ('connecting', 'handshake') else 5
            wait = max(0, min(wait, next_settings - now, next_status - now))
            r, w, _ = select.select(rd, wr, [], wait)
            now = time.monotonic()
            if up.sock and (up.sock in r or up.sock in w):
                for data in up.step(now):
                    self.answer(data, 'tls', now)
            if self.plain in r:
                self.read_plain(now)
            if self.udp in r:
                self.read_udp(now)
            if self.tcp in r:
                self.accept(now)
            for s in set(r) | set(w):
                c = self.clients.get(s.fileno()) if s.fileno() >= 0 else None
                if c and c.sock is s:
                    self.serve_client(c, s in r, now)

    def read_plain(self, now):
        while True:
            try:
                data, addr = self.plain.recvfrom(65535)
            except BlockingIOError:
                return
            except OSError:
                continue
            if addr[0] in self.settings.plain:
                self.answer(data, 'plain', now)

    def read_udp(self, now):
        for _ in range(100):
            try:
                data, addr = self.udp.recvfrom(4096)
            except OSError:
                return
            self.ask(data, self.udp_reply(addr, udp_size(data)), now)

    def accept(self, now):
        try:
            sock, _ = self.tcp.accept()
        except OSError:
            return
        if len(self.clients) >= MAX_CLIENTS:
            sock.close()
            return
        sock.setblocking(False)
        self.clients[sock.fileno()] = Client(sock, now)

    def serve_client(self, c, readable, now):
        if c.out:
            self.flush_client(c)
        if not readable or c.sock.fileno() < 0:
            return
        try:
            chunk = c.sock.recv(16384)
        except BlockingIOError:
            return
        except OSError:
            chunk = b''
        if not chunk:
            self.drop_client(c)
            return
        c.seen = now
        c.inp += chunk
        for data in frames(c.inp):
            self.ask(data, self.tcp_reply(c), now)


if __name__ == '__main__':
    log('controld_dns %s starting (Python %s)' % (VERSION, sys.version.split()[0]))
    Service().run()
