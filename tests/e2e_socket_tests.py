#!/usr/bin/env python3
"""e2e_socket_tests.py — daemon Socket 端到端测试（需在 Linux/Android 等 POSIX 主机运行）

用法: e2e_socket_tests.py <sock_path> <daemon_binary> <root_dir>
要求: daemon 已由 e2e_linux.sh 启动；root_dir 为 0700 专属目录。
输出: PASS/FAIL 明细；最终一行 `E2E PASS: n FAIL: m`。
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time

sock_path, daemon_bin, root_dir = sys.argv[1], sys.argv[2], sys.argv[3]
passed = 0
failed = 0


def check(cond, name):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def connect(timeout=4.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    return s


def exchange(payload: bytes, timeout=4.0):
    s = connect(timeout)
    try:
        s.sendall(payload)
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", "replace").strip()
    finally:
        s.close()


def j(obj):
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"


# 1. status ok (baseline) -------------------------------------------------
r = json.loads(exchange(j({"op": "status"})))
check(r.get("ok") is True and r.get("mode") == "off", "status ok & initial mode off")
check(r.get("capabilitiesMissing") is True and r.get("applied") is False, "status honest flags")

# 2. invalid JSON ---------------------------------------------------------
r = json.loads(exchange(b"this is not json\n"))
check(r.get("ok") is False and r.get("code") == "invalid_json", "invalid_json rejected")

# 3. fragmented send (split bytes with delay) -------------------------------
payload = j({"op": "config.set", "field": "enabled", "value": True,
             "expectedRevision": 0, "opId": "e2e-op-0001-fragmented"})
s = connect()
s.sendall(payload[:10])
time.sleep(0.1)
s.sendall(payload[10:])
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()
r = json.loads(data.decode())
check(r.get("ok") is True and r.get("code") == "config_updated" and r.get("desiredRevision") == 1,
      "fragmented request reassembled and processed")

# 4. half-close (send request without newline then shutdown write) --------
s = connect()
s.sendall(json.dumps({"op": "config.get"}, separators=(",", ":")).encode())
s.shutdown(socket.SHUT_WR)
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()
check(b'"ok":true' in data and b'"rev":1' in data, "half-closed request still answered")

# 5. stale revision --------------------------------------------------------
r = json.loads(exchange(j({"op": "config.set", "field": "abroad", "value": True,
                           "expectedRevision": 0, "opId": "e2e-op-0002-stale"})))
check(r.get("ok") is False and r.get("code") == "stale_revision" and r.get("currentRev") == 1,
      "stale_revision reported with currentRev")

# 6. duplicate opId same request returns original result -------------------
req = {"op": "config.set", "field": "abroad", "value": True,
       "expectedRevision": 1, "opId": "e2e-op-0003-dup"}
r1 = exchange(j(req))
r2 = exchange(j(req))
check(r1 == r2 and json.loads(r1).get("ok") is True, "duplicate opId+same request returns cached result")

# 7. same opId different content -------------------------------------------
r = json.loads(exchange(j({"op": "config.set", "field": "abroad", "value": False,
                           "expectedRevision": 1, "opId": "e2e-op-0003-dup"})))
check(r.get("ok") is False and r.get("code") == "opid_conflict", "same opId different request rejected")

# 8. oversize frame ----------------------------------------------------------
s = connect(timeout=5.0)
try:
    s.sendall(b"a" * 5000)
    data = s.recv(4096)
    s.close()
except (BrokenPipeError, ConnectionResetError, socket.timeout):
    data = b""
check(b"frame_too_large" in data or data == b"", "oversize frame rejected")

# 9. slow client does not block forever ---------------------------------------
slow = connect(timeout=6.0)  # connect but never send
t0 = time.time()
r = json.loads(exchange(j({"op": "status"}), timeout=8.0))
elapsed = time.time() - t0
slow.close()
check(r.get("ok") is True and elapsed < 6.0, "slow idle client released by 2s deadline (elapsed=%.2fs)" % elapsed)

# 10. socket perms 0600 ---------------------------------------------------------
mode = os.stat(sock_path).st_mode & 0o777
check(mode == 0o600, "socket mode is 0600 (actual %o)" % mode)

# 11. single instance refused (same socket path; exited quickly by lock) ---------
r2 = subprocess.run([daemon_bin, sock_path, os.path.join(root_dir, "config.json")],
                    capture_output=True, text=True, timeout=10)
check(r2.returncode != 0, "second instance on same socket refused")

# 12. non-socket file at socket path refused & untouched ---------------------------
reg = os.path.join(root_dir, "run", "not_a_socket")
with open(reg, "w") as f:
    f.write("keepme")
r3 = subprocess.run([daemon_bin, reg, os.path.join(root_dir, "config.json")],
                    capture_output=True, text=True, timeout=10)
check(r3.returncode != 0 and os.path.isfile(reg) and open(reg).read() == "keepme",
      "non-socket path refused and not deleted")

print("E2E PASS: %d FAIL: %d" % (passed, failed))
sys.exit(0 if failed == 0 else 1)
