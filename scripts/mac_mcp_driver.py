#!/usr/bin/env python3
"""MCP driver for MacPendingAgentsUITests (scripts/mac_agents_checks.sh): follows a test log for 'MAC-CHECK flag <name>' lines and runs
`lgk mcp` (newline JSON-RPC over stdio) from the built app. Replies are logged and written to OUTDIR/<flag>.json."""
import glob
import json
import os
import socket
import subprocess
import sys
import threading
import time

log, lgk, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(outdir, exist_ok=True)
def say(*a): print(time.strftime('%H:%M:%S'), *a, flush=True)
def call(flag, tool, args):
    p = subprocess.Popen([lgk, 'mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    def send(o): p.stdin.write(json.dumps(o) + '\n'); p.stdin.flush()
    send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lgk-test-driver","version":"1"}}})
    init = p.stdout.readline()
    send({"jsonrpc":"2.0","method":"notifications/initialized"})
    send({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":args}})
    reply = p.stdout.readline()
    say(flag, tool, 'init ok' if init else 'NO INIT', 'reply:', reply.strip()[:600])
    open(os.path.join(outdir, flag + '.json'), 'w').write(reply)
    p.stdin.close(); p.terminate()
    return reply
def fill_sock(flag):
    socks = glob.glob(os.path.expanduser('~/Library/Group Containers/*uitest*/**/fill.sock'), recursive=True)
    say(flag, 'fill.sock candidates', socks)
    for s in socks:
        try:
            c = socket.socket(socket.AF_UNIX); c.settimeout(10); c.connect(s)
            c.sendall(b'{"action":"agent_fill_poll","host":"example.com"}\n')
            data = c.recv(65536); say(flag, 'fill.sock answered other program with', repr(data[:300]))
        except Exception as e: say(flag, 'fill.sock', s, 'error', repr(e))
grants = {}
def on(flag):
    if flag in ('mcp-deny', 'mcp-approve') or flag.startswith('mcp-list'):
        call(flag, 'list_sites', {})
    elif flag in ('mcp-timeout', 'mcp-touchid') or flag.startswith('mcp-request'):
        site = flag.split(':', 1)[1] if ':' in flag else 'example.com'
        r = call(flag, 'request_login', {"site": site, "purpose": "pending-check test"})
        try:
            txt = json.loads(r)['result']['content'][0]['text']; g = json.loads(txt).get('grant')
            if g: grants['last'] = g
        except Exception: pass
    elif flag == 'mcp-fill':
        fill_sock(flag)
        if 'last' in grants: call(flag, 'fill_login', {"grant": grants['last']})
    elif flag == 'mcp-end':
        say('end')
pos = 0
while not os.path.exists(log): time.sleep(0.5)
with open(log, errors='replace') as f:
    while True:
        line = f.readline()
        if not line: time.sleep(0.3); continue
        if 'MAC-CHECK flag ' in line and 'print(' not in line:
            flag = line.split('MAC-CHECK flag ', 1)[1].strip().split()[0]
            say('flag', flag); threading.Thread(target=on, args=(flag,), daemon=True).start()
