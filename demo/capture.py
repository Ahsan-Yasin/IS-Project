"""Capture evidence from a local vault populated with fictional documents and accounts."""

import argparse
import secrets
import tempfile
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from tests.support import make_test_vault, stage_invalid_ciphertext

FIXTURES = Path(__file__).resolve().parent


def capture(page, origin, pictures, app, recording):
    passwords = {}

    def screenshot(name, hold=1200):
        page.screenshot(path=pictures / name, animations="disabled")
        if recording:
            page.wait_for_timeout(hold)

    def register(name):
        passwords[name] = secrets.token_urlsafe(20)
        page.goto(f"{origin}/register")
        page.get_by_label("Username").fill(name)
        page.get_by_label("Password").fill(passwords[name])
        page.get_by_role("button", name="Create account", exact=True).click()
        expect(page.get_by_role("heading", name="Sign in to your vault")).to_be_visible()

    def sign_in(name):
        page.goto(f"{origin}/login")
        page.get_by_label("Username").fill(name)
        page.get_by_label("Password").fill(passwords[name])
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Document library")).to_be_visible()

    def sign_out():
        page.get_by_role("button", name="Sign out").click()

    def upload(filename):
        page.get_by_role("link", name="Library", exact=True).click()
        page.get_by_label("File", exact=True).set_input_files(FIXTURES / filename)
        page.get_by_role("button", name="Upload document").click()
        expect(page.get_by_role("heading", name=filename)).to_be_visible()

    def share(name, role):
        page.get_by_label("Recipient username").fill(name)
        page.get_by_label("Role", exact=True).select_option(role)
        page.get_by_label("Expires after").select_option("day")
        page.get_by_role("button", name="Grant access").click()
        expect(page.get_by_role("status")).to_contain_text(f"access granted to {name}")

    page.goto(origin)
    screenshot("00-sign-in.png", 800)
    for name in ("demo_owner", "demo_viewer", "demo_editor", "demo_outsider"):
        register(name)
    passwords["demo_admin"] = secrets.token_urlsafe(20)
    password = passwords["demo_admin"]
    result = app.test_cli_runner().invoke(args=["create-admin", "demo_admin"], input=f"{password}\n{password}\n")
    if result.exit_code:
        raise RuntimeError("Could not create the disposable demonstration administrator.")

    sign_in("demo_owner")
    upload("revised-briefing.txt")
    upload("site-briefing.txt")
    document = page.url
    share("demo_editor", "editor")
    share("demo_viewer", "viewer")
    page.get_by_role("button", name="Verify integrity").click()
    expect(page.get_by_role("status")).to_have_text("Integrity verified for revision 1.")
    screenshot("02-owner-sharing.png", 2300)
    page.get_by_role("link", name="Library", exact=True).click()
    expect(page.get_by_role("table")).to_contain_text("site-briefing.txt")
    screenshot("01-owner-library.png", 1800)
    sign_out()

    sign_in("demo_viewer")
    expect(page.get_by_role("table")).to_contain_text("site-briefing.txt")
    page.get_by_role("link", name="site-briefing.txt").click()
    expect(page.get_by_role("heading", name="Manage access")).to_have_count(0)
    expect(page.get_by_role("button", name="Replace file")).to_have_count(0)
    screenshot("03-viewer-access.png", 1800)
    with page.expect_download() as browser_download:
        page.get_by_role("link", name="Download").click()
    if browser_download.value.path().read_bytes() != (FIXTURES / "site-briefing.txt").read_bytes():
        raise RuntimeError("Downloaded bytes differ from the synthetic input.")
    sign_out()

    sign_in("demo_outsider")
    response = page.goto(document + "/download")
    if response.status != 404:
        raise RuntimeError(f"Expected a denied download, received {response.status}.")
    expect(page.get_by_role("heading", name="Document unavailable")).to_be_visible()
    screenshot("04-unauthorized.png", 1800)
    sign_out()

    sign_in("demo_owner")
    page.goto(document)
    page.get_by_role("button", name="Revoke access for demo_viewer").click()
    expect(page.get_by_role("status")).to_have_text("Access revoked for future requests.")
    screenshot("05-owner-revocation.png", 1800)
    sign_out()

    sign_in("demo_viewer")
    response = page.goto(document + "/download")
    if response.status != 404:
        raise RuntimeError(f"Expected the revoked grant to return 404, received {response.status}.")
    screenshot("06-revoked.png", 1800)
    sign_out()

    sign_in("demo_owner")
    stage_invalid_ciphertext(app, document.rsplit("/", 1)[1])
    page.goto(document)
    page.get_by_role("button", name="Verify integrity").click()
    expect(page.get_by_role("alert")).to_contain_text("Integrity check failed")
    screenshot("07-integrity-failure.png", 2300)
    page.get_by_role("link", name="Library", exact=True).click()
    page.set_viewport_size({"width": 390, "height": 844})
    expect(page.get_by_role("heading", name="Document library")).to_be_visible()
    if page.evaluate("document.documentElement.scrollWidth > window.innerWidth"):
        raise RuntimeError("The mobile page exceeds its viewport width.")
    screenshot("09-mobile-library.png", 500)
    page.set_viewport_size({"width": 1360, "height": 940})
    sign_out()

    sign_in("demo_admin")
    page.get_by_role("link", name="Audit log").click()
    expect(page.get_by_role("status")).to_contain_text("Audit chain verified")
    expect(page.get_by_role("table")).to_contain_text("integrity_check_failed")
    screenshot("08-audit-log.png", 2300)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-executable", type=Path)
    parser.add_argument("--screenshots", default=Path("docs/screenshots"), type=Path)
    parser.add_argument("--video", type=Path, help="Optional WEBM output (requires Playwright ffmpeg).")
    args = parser.parse_args()
    args.screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sdms-evidence-") as work:
        app = make_test_vault(Path(work) / "vault")
        server = make_server("127.0.0.1", 0, app, threaded=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=args.browser_executable)
                context = browser.new_context(
                    viewport={"width": 1360, "height": 940}, device_scale_factor=1,
                    accept_downloads=True, record_video_dir=Path(work) / "video" if args.video else None,
                    record_video_size={"width": 1360, "height": 940} if args.video else None,
                )
                page = context.new_page()
                try:
                    capture(page, f"http://127.0.0.1:{server.server_port}", args.screenshots, app, bool(args.video))
                finally:
                    context.close()
                if args.video:
                    args.video.parent.mkdir(parents=True, exist_ok=True)
                    page.video.save_as(args.video)
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    print(f"Captured browser evidence in {args.screenshots}")


if __name__ == "__main__":
    main()
