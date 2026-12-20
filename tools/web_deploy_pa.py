#!/usr/bin/env python3
"""نشر نسخ الويب على PythonAnywhere: tar واحد لكل تطبيق + فكّه وتبديله في كونسول."""
import argparse, json, os, sys, time, urllib.error, urllib.parse, urllib.request

API = "https://www.pythonanywhere.com/api/v0/user"
APPS = ["customer", "partner", "driver", "admin"]


def post(token, user, path, data=b"", ctype=None):
    req = urllib.request.Request(f"{API}/{user}{path}", data=data, method="POST")
    req.add_header("Authorization", f"Token {token}")
    if ctype:
        req.add_header("Content-Type", ctype)
    with urllib.request.urlopen(req, timeout=180) as r:
        return r.status, r.read().decode("utf-8", "replace")


def get(token, user, path):
    req = urllib.request.Request(f"{API}/{user}{path}", method="GET")
    req.add_header("Authorization", f"Token {token}")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def upload(token, user, remote_path, local_path, tries=6):
    data = open(local_path, "rb").read()
    boundary = "----3macweb%d" % int(time.time())
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="content"; filename="{os.path.basename(remote_path)}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    dest = urllib.parse.quote(remote_path, safe="/")
    delay = 4
    for attempt in range(1, tries + 1):
        try:
            req = urllib.request.Request(f"{API}/{user}/files/path{dest}", data=body, method="POST")
            req.add_header("Authorization", f"Token {token}")
            req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
            with urllib.request.urlopen(req, timeout=600) as r:
                if 200 <= r.status < 300:
                    return
        except urllib.error.HTTPError as e:
            if e.code != 429 or attempt == tries:
                raise
        print(f"  429 — استنى {delay}s (محاولة {attempt})")
        time.sleep(delay)
        delay = min(delay * 2, 60)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--web-root", default="/home/threemak/3mac-server/web")
    a = ap.parse_args()

    token = os.environ["PA_TOKEN"].strip()
    user = os.environ.get("PA_USER", "threemak")

    for app in APPS:
        tgz = os.path.join(a.dir, f"{app}.tgz")
        if not os.path.exists(tgz):
            print(f"!! مفيش {tgz}"); sys.exit(1)
        remote = f"/home/{user}/web-{app}.tgz"
        print(f"== {app}: {os.path.getsize(tgz)/1e6:.1f} MB → {remote}")
        upload(token, user, remote, tgz)

    parts = [f"cd {a.web_root}"]
    for app in APPS:
        parts.append(f"rm -rf .new-{app} && mkdir -p .new-{app} && tar xzf /home/{user}/web-{app}.tgz -C .new-{app}")
    for app in APPS:
        parts.append(f"rm -rf {app}.old; mv {app} {app}.old 2>/dev/null; mv .new-{app} {app}")
    cmd = " && ".join(parts) + " && echo WEB_DEPLOY_OK\n"

    st, body = post(token, user, "/consoles/", json.dumps({"executable": "bash", "working_directory": a.web_root}).encode(), "application/json")
    cid = json.loads(body)["id"]
    print(f"console {cid}")
    post(token, user, f"/consoles/{cid}/send_input/", json.dumps({"input": cmd}).encode(), "application/json")
    for _ in range(40):
        time.sleep(6)
        out = get(token, user, f"/consoles/{cid}/get_latest_output/").get("output", "")
        if "WEB_DEPLOY_OK" in out:
            print(out[-1500:]); print("OK"); return
        if "tar: " in out or "No such file" in out:
            print(out[-1500:]); sys.exit(1)
    print("!! مفيش تأكيد من الكونسول"); sys.exit(1)


if __name__ == "__main__":
    main()
