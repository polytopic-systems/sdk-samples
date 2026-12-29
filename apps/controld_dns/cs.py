"""Minimal NCOS config-store client (wire-compatible with cradlepoint/sdk-samples cp.py).

get('status/system/sdk'), put('config/system/asset_id', 'x'), post(...), delete(...),
log('text'), appdata('name'). On the router it talks to /var/tmp/cs.sock.
"""
import json
import re
import socket
import sys

_SOCK = '/var/tmp/cs.sock'
_EOH = b'\r\n\r\n'


def _receive(sock):
    sock.settimeout(5.0)
    data = b''
    eoh = -1
    while eoh < 0:
        buf = sock.recv(8192)
        if not buf:
            break
        data += buf
        eoh = data.find(_EOH)
    if eoh < 0:
        return {'status': 'error', 'data': None}
    st = re.search(rb'status: \w*', data)
    cl = re.search(rb'content-length: \w*', data)
    if not st or not cl:
        return {'status': 'error', 'data': None}
    remaining = int(cl.group(0)[16:]) - (len(data) - eoh - len(_EOH))
    while remaining > 0:
        buf = sock.recv(8192)
        if not buf:
            break
        data += buf
        remaining -= len(buf)
    body = data[eoh:].decode()
    try:
        result = json.loads(body)
    except ValueError:
        result = body.strip()
    return {'status': st.group(0)[8:].decode(), 'data': result}


def _dispatch(cmd):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(_SOCK)
            sock.sendall(cmd.encode('ascii'))
            return _receive(sock)
    except Exception as e:  # noqa: BLE001
        log('cs dispatch error: %s' % e)
        return None


def get(base, query='', tree=0):
    r = _dispatch('get\n%s\n%s\n%s\n' % (base, query, tree))
    return r.get('data') if r else None


def put(base, value='', query='', tree=0):
    return _dispatch('put\n%s\n%s\n%s\n%s\n' % (base, query, tree, json.dumps(value)))


def post(base, value='', query=''):
    return _dispatch('post\n%s\n%s\n%s\n' % (base, query, json.dumps(value)))


def delete(base, query=''):
    return _dispatch('delete\n%s\n%s\n' % (base, query))


def log(value=''):
    # The router keeps an app's stdout in its log.
    sys.stdout.write('%s\n' % value)
    sys.stdout.flush()


def appdata(name='', default=None):
    """A value set in NCM (group or router config: system > sdk > appdata), or default."""
    items = get('config/system/sdk/appdata') or []
    if not name:
        return items
    for item in items:
        if item.get('name', '').lower() == name.lower():
            return item.get('value')
    return default
