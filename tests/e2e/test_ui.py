"""Browser E2E against the running lab (containers up, seeded, API started). Run: IAMLAB_E2E=1 python -m pytest tests/e2e -q
Starts the API itself on a free port."""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from iamlab import config  # noqa: E402

pytestmark = pytest.mark.skipif(os.environ.get("IAMLAB_E2E") != "1", reason="set IAMLAB_E2E=1 with the lab running")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def server():
    port = free_port()
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "iamlab.app:create_app", "--factory", "--port", str(port)],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(url + "/api/health", timeout=1)
            break
        except OSError:
            time.sleep(0.5)
    yield url
    proc.terminate()
    proc.wait(timeout=10)


def test_sign_in_assess_check_and_audit(server):
    from playwright.sync_api import expect, sync_playwright
    pw = config.lab_user_passwords()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge", headless=True)
        page = b.new_page(viewport={"width": 1300, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(server)
        expect(page.locator("#ids tr")).to_have_count(9, timeout=20000)     # 8 directory accounts + legacy-svc
        page.get_by_label("Username").fill("alice")
        page.get_by_label("Password").fill("wrong-password")
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#loginmsg")).to_contain_text("invalid username or password")
        page.get_by_label("Username").fill("alice")
        page.get_by_label("Password").fill(pw["alice"])
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_text("signed in as alice")).to_be_visible()
        page.get_by_role("button", name="Run assessment").click()
        expect(page.locator("#findings")).to_contain_text("Enabled identity-provider account has no directory record")
        expect(page.locator("#findings")).to_contain_text("legacy-svc")
        page.get_by_label("User to check").fill("frank")
        page.get_by_label("Permission").fill("directory:write")
        page.get_by_role("button", name="Check").click()
        expect(page.locator("#accessout")).to_contain_text("DENY directory:write for frank")
        expect(page.locator("#accessout")).to_contain_text("multi-factor")
        page.get_by_role("button", name="Load").click()
        expect(page.locator("#audit")).to_contain_text("login-succeeded")
        assert errors == []
        b.close()
