_REMOTE_SNAPSHOT_PY = r'''
import http.client, json, os, subprocess, time

token = subprocess.check_output(
    ["sudo", "cat", "/var/lib/vgt/gedefense-access/dashboard.token"], text=True
).strip()

_port = int(os.environ.get("GD_API_PORT", "9844"))
state = [http.client.HTTPConnection("127.0.0.1", _port, timeout=5.0)]
hdrs = {"Authorization": f"Bearer {token}", "Connection": "keep-alive"}

def get_json(path):
    for attempt in range(3):
        try:
            state[0].request("GET", path, headers=hdrs)
            resp = state[0].getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 429 or resp.status >= 500:
                time.sleep(0.3 * (attempt + 1))
                continue
            if resp.status != 200:
                return {"_error": f"HTTP {resp.status}"}
            return json.loads(body)
        except Exception as exc:
            try:
                state[0].close()
            except Exception:
                pass
            state[0] = http.client.HTTPConnection("127.0.0.1", _port, timeout=5.0)
            if attempt < 2:
                time.sleep(0.2)
                continue
            return {"_error": str(exc)}
    return {"_error": "HTTP 429 rate limited"}

out = {
    "status": get_json("/api/v1/status"),
    "l7": get_json("/api/v1/l7/findings"),
    "kinetic_live": get_json("/api/v1/kinetic/live"),
    "kinetic_events": get_json("/api/v1/kinetic/events"),
    "titan_exec_events": get_json("/api/v1/titan/exec/events"),
    "worker_guard": get_json("/api/v1/worker-guard/status"),
    "styx": get_json("/api/v1/styx/status"),
    "tls_sensor": get_json("/api/v1/tls-sensor/status"),
    "responses": get_json("/api/v1/responses"),
    "attack_stories": get_json("/api/v1/xdr/attack-stories"),
    "forensics": get_json("/api/v1/forensics/export?format=json"),
}
state[0].close()
print(json.dumps(out))
'''


