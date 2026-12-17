"""Run a native release with empty PATH and disposable SQLite data.

Requires Python 3 on the test host only. Use a binary matching the host OS/CPU.
"""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="bin/easm")
    parser.add_argument("--temp-root")
    args = parser.parse_args()
    binary = Path(args.binary).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="easm-release-", dir=args.temp_root) as directory:
        data = Path(directory)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.startswith("EASM_") and k != "DATABASE_URL"}
        env.update(PATH="", DATABASE_URL="", EASM_STORAGE="sqlite",
                   EASM_LISTEN=f"127.0.0.1:{port}", EASM_CHROME_PATH=str(data / "missing-chrome"))
        client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def request(path, body=None):
            req = urllib.request.Request(f"http://127.0.0.1:{port}" + path,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json", "X-EASM-Request": "1"})
            with client.open(req, timeout=5) as response:
                raw = response.read()
                return json.loads(raw) if response.headers.get("Content-Type", "").startswith("application/json") else raw

        def start(log, data_dir="data"):
            process = subprocess.Popen([str(binary), "serve", "-data-dir", data_dir],
                                       cwd=data, env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise AssertionError(f"server exited with {process.returncode}")
                    try:
                        request("/healthz")
                        return process
                    except OSError:
                        time.sleep(0.1)
                raise AssertionError("server readiness failed")
            except BaseException:
                stop(process)
                raise

        def stop(process):
            if process.poll() is None:
                process.terminate()
            try:
                code = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise AssertionError("graceful shutdown timed out")
            assert code == 0, f"server exit code: {code}"

        def command(*arguments):
            return subprocess.run([str(binary), *arguments], cwd=data, env=env,
                                  capture_output=True, text=True, timeout=30)

        log_path = data / "server.log"
        try:
            with log_path.open("w") as log:
                process = start(log)
                try:
                    assert request("/api/setup")["required"]
                    assert b"<html" in request("/")
                    credentials = {"username": "admin", "password": "release-smoke-password"}
                    request("/api/setup", credentials)
                    request("/api/login", credentials)
                    system = request("/api/system")
                    assert not system["capabilities"]["screenshots"]["available"]
                    policy = system["default_policy"]
                    policy["schedule"] = "manual"
                    project = request("/api/projects", {"name": "release-smoke", "policy": policy})["id"]
                    request(f"/api/projects/{project}/roots", {"domains": ["example.test"]})
                    assert request("/api/dictionaries")
                    locked = command("migrate", "-data-dir", "data")
                    assert locked.returncode != 0 and "already in use" in locked.stderr, locked.stderr
                finally:
                    stop(process)

                process = start(log)
                try:
                    assert not request("/api/setup")["required"]
                    assert request("/api/projects")  # Session survives restart.
                    request("/api/login", credentials)
                    assert request(f"/api/projects/{project}/roots")
                finally:
                    stop(process)

                for arguments in (("backup", "-data-dir", "data", "-output", "backup"),
                                  ("restore", "-backup", "backup", "-data-dir", "restored")):
                    result = command(*arguments)
                    assert result.returncode == 0, result.stderr
                process = start(log, "restored")
                try:
                    request("/api/login", credentials)
                    assert request(f"/api/projects/{project}/roots")
                finally:
                    stop(process)
            logs = log_path.read_text()
            if os.geteuid() != 0:
                assert "当前不是 root" in logs, logs
            assert "libpcap" in logs, logs
            print(f"{binary.name}: empty-PATH setup/login/assets/lock/restart/session/backup/restore PASS")
        except BaseException:
            print(log_path.read_text())
            raise


if __name__ == "__main__":
    main()
