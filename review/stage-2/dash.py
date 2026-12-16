"""Inspector's dashboard check (spec stage 2 "Dashboard", D-41..D-46), in a real browser.

    python dash.py URL --out DIR

Needs the buildathon venv (httpx, playwright with its chromium). Resets the service with its own
fleet, then drives /dashboard at a desktop (1440x900) and a phone (390x844) viewport through every
state the specification names, comparing what the page shows with the API, and saves a screenshot
per state into DIR. Every request the page makes must go to the service's own origin.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from urllib.parse import urlsplit

import httpx
from playwright.sync_api import sync_playwright

FEED, SCAN, OPS, T1, T2 = "tok-feed", "tok-scan", "tok-ops", "tok-t1", "tok-t2"
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f"  -- {detail}"), flush=True)
    return ok


class Api:
    def __init__(self, url):
        self.h = httpx.Client(base_url=url, timeout=10)

    def post(self, path, tok, body):
        hd = {"Content-Type": "application/json", "Idempotency-Key": uuid.uuid4().hex}
        if tok:
            hd["Authorization"] = f"Bearer {tok}"
        r = self.h.post(path, content=json.dumps(body), headers=hd)
        return r.status_code, (r.json() if r.content else None)

    def get(self, path, tok, **params):
        r = self.h.get(path, headers={"Authorization": f"Bearer {tok}"}, params=params)
        return r.status_code, r.json()


def build_fleet(api):
    deps = [{"deployment_id": f"dep.{i}:x", "team_id": "t1" if i < 2 else "t2", "criticality": 1 + i,
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(4)]
    s, _ = api.post("/_test/reset", None, {"teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
                                           "deployments": deps, "feed_token": FEED, "scanner_token": SCAN,
                                           "ops_token": OPS})
    assert s == 204, s
    rel = [("plain", "libz", "1.0.0"), ("wren", "libz", "1.4.0-rc.2+exp.7"), ("heron", "libh", "1!2.0rc1"),
           ("crane", "libc", "2:0.9~rc1-1"), ("crane", "libc", "3.0"), ("wren", "libz", "2.0.0")]
    for eco, pkg, v in rel:
        api.post("/releases", FEED, {"ecosystem": eco, "package": pkg, "version": v, "day": 0})
    for d in deps:
        api.post(f"/deployments/{d['deployment_id']}/scans", SCAN, {"day": 0, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2+exp.7"},
            {"ecosystem": "heron", "package": "libh", "version": "1!2.0rc1"},
            {"ecosystem": "crane", "package": "libc", "version": "2:0.9~rc1-1"}]})
    n = 0
    for eco, pkg, count in (("wren", "libz", 16), ("plain", "libz", 2), ("heron", "libh", 2), ("crane", "libc", 1)):
        for i in range(count):
            n += 1
            api.post("/advisories", FEED, {"advisory_id": f"ADV_{eco}.{i:02}", "ecosystem": eco, "package": pkg,
                                           "ranges": [{"introduced": None, "fixed": None}],
                                           "severity": (95, 75, 50, 10)[i % 4], "likelihood": 5, "day": 1})
    api.post("/advisories/ADV_wren.01/exploited", FEED, {"day": 2})
    api.post("/advisories/ADV_heron.00/exploited", FEED, {"day": 2})
    api.post("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 12})   # day 12: sev 95 overdue
    # 4 deployments x 21 advisories = 84 exposures (> 50); wren 64 (> 50)


def visible_testids(page, prefix):
    return page.evaluate(
        """(p) => [...document.querySelectorAll('[data-testid]')].filter(e => e.dataset.testid.startsWith(p) &&
              !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length) &&
              getComputedStyle(e).visibility !== 'hidden').map(e => e.dataset.testid)""", prefix)


def tid(page, t):
    return page.locator(f'[data-testid="{t}"]')


def expected_rows(api, eco):
    params = {"limit": "50"}
    if eco:
        params["ecosystem"] = eco
    s, js = api.get("/exposures", OPS, **params)
    rows = []
    for e in js["exposures"]:
        state = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
        rows.append((f"exposure-{e['deployment_id']}/{e['advisory_id']}", f"{e['ecosystem']} {e['package']}", e["version"],
                     str(e["fix_by"]), state))
    return rows


def shown_rows(page):
    return page.evaluate(
        """() => { const c = document.querySelector('[data-testid="exposures"]'); if (!c) return null;
             return [...c.children].map(r => { const id = r.dataset.testid || '';
               const t = (s) => { const e = r.querySelector('[data-testid="' + CSS.escape(id + s) + '"]'); return e ? e.textContent : null; };
               return [id, t('-package'), t('-version'), t('-due'), t('-state')]; }); }""")


def no_fleet(page, label):
    vis = visible_testids(page, "summary-") + visible_testids(page, "exposure-")
    check(f"{label}: no summary-*/exposure-* element visible", not vis, str(vis[:5]))


def fleet_ok(page, api, eco, label):
    s, summ = api.get("/summary", OPS)
    for f in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
        t = f"summary-{f.replace('_', '-')}"
        loc = tid(page, t)
        txt = loc.text_content() if loc.count() == 1 else None
        check(f"{label}: {t} = {summ[f]} (plain decimal, visible)", loc.count() == 1 and loc.is_visible() and txt == str(summ[f]), f"{loc.count()} {txt!r}")
    want = expected_rows(api, eco)
    got = shown_rows(page)
    got = [tuple(r) for r in got] if got is not None else None
    check(f"{label}: exposures container children are exactly the first 50 rows of GET /exposures (ecosystem {eco!r}), in order, texts exact",
          got == want, f"got {len(got) if got else got} rows, want {len(want)}; first diff {next(((g, w) for g, w in zip(got or [], want) if g != w), None)}")
    check(f"{label}: exposures container visible", tid(page, "exposures").count() == 1 and tid(page, "exposures").is_visible())


def error_shown(page, label):
    e = tid(page, "dashboard-error")
    ok = e.count() == 1 and e.is_visible() and (e.text_content() or "").strip() != ""
    check(f"{label}: dashboard-error visible with a message", ok, f"count {e.count()}")


def error_hidden(page, label):
    e = tid(page, "dashboard-error")
    check(f"{label}: dashboard-error absent or hidden", e.count() == 0 or not e.is_visible())


def drive(pw, url, api, viewport, out):
    label0 = f"{viewport[0]}x{viewport[1]}"
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": viewport[0], "height": viewport[1]})
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(url))
    foreign = []
    page.on("request", lambda r: foreign.append(r.url) if not r.url.startswith(origin) and not r.url.startswith("data:") else None)

    def shot(name):
        page.screenshot(path=os.path.join(out, f"{label0}-{name}.png"), full_page=True)

    def settle():
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(300)

    page.goto(url + "/dashboard")
    settle()
    for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
        check(f"{label0} initial: {t} visible", tid(page, t).count() == 1 and tid(page, t).is_visible())
    tags = page.evaluate("""() => ['dashboard-token','dashboard-open','dashboard-refresh','exposures-ecosystem'].map(
        t => { const e = document.querySelector('[data-testid="' + t + '"]'); return e ? e.tagName : null; })""")
    check(f"{label0} initial: input, button, button, select", tags == ["INPUT", "BUTTON", "BUTTON", "SELECT"], str(tags))
    opts = page.evaluate("""() => [...document.querySelectorAll('[data-testid="exposures-ecosystem"] option')].map(o => o.value)""")
    check(f"{label0} initial: select has exactly five options '', plain, wren, heron, crane", opts == ["", "plain", "wren", "heron", "crane"], str(opts))
    no_fleet(page, f"{label0} initial")
    error_hidden(page, f"{label0} initial")
    shot("1-initial")

    tid(page, "dashboard-token").fill("not-a-token")
    tid(page, "dashboard-open").click()
    settle()
    error_shown(page, f"{label0} unknown token")
    no_fleet(page, f"{label0} unknown token")
    shot("2-unknown-token")

    tid(page, "dashboard-token").fill(T1)
    tid(page, "dashboard-open").click()
    settle()
    error_shown(page, f"{label0} team token (403)")
    no_fleet(page, f"{label0} team token")
    shot("3-team-token")

    tid(page, "dashboard-token").fill(OPS)
    tid(page, "dashboard-open").click()
    settle()
    error_hidden(page, f"{label0} ops open")
    fleet_ok(page, api, "", f"{label0} ops open")
    check(f"{label0} ops open: token kept in the input", tid(page, "dashboard-token").input_value() == OPS)
    shot("4-open")

    for eco in ("heron", "wren", "crane", "plain"):
        tid(page, "exposures-ecosystem").select_option(eco)
        settle()
        fleet_ok(page, api, eco, f"{label0} filter {eco}")
    shot("5-filter-plain")

    # change the fleet, then refresh: filter and token kept
    tid(page, "exposures-ecosystem").select_option("wren")
    settle()
    api.post("/deployments/dep.0:x/scans", SCAN, {"day": 13, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]})
    api.post("/advisories/ADV_wren.02/exploited", FEED, {"day": 13})
    tid(page, "dashboard-refresh").click()
    settle()
    check(f"{label0} refresh: filter kept (wren)", tid(page, "exposures-ecosystem").input_value() == "wren")
    fleet_ok(page, api, "wren", f"{label0} refresh after change")
    shot("6-refresh")

    # empty list: crane on a fleet where crane exposures are gone
    for d in ("dep.1:x", "dep.2:x", "dep.3:x"):
        api.post(f"/deployments/{d}/scans", SCAN, {"day": 13, "packages": [{"ecosystem": "crane", "package": "libc", "version": "3.0"}]})
    tid(page, "exposures-ecosystem").select_option("crane")
    settle()
    fleet_ok(page, api, "crane", f"{label0} empty crane list")
    shot("7-empty")

    # wrong token after success: error, no fleet
    tid(page, "dashboard-token").fill(T2)
    tid(page, "dashboard-refresh").click()
    settle()
    error_shown(page, f"{label0} refresh with team token after success")
    no_fleet(page, f"{label0} refresh with team token after success")
    shot("8-error-after-success")

    tid(page, "dashboard-token").fill(OPS)
    tid(page, "dashboard-open").click()
    settle()
    error_hidden(page, f"{label0} reopen with ops")
    fleet_ok(page, api, "crane", f"{label0} reopen keeps filter crane")
    width = page.evaluate("() => document.documentElement.scrollWidth")
    check(f"{label0}: no page-level horizontal overflow (scrollWidth {width} <= {viewport[0]})", width <= viewport[0], str(width))
    check(f"{label0}: every request went to the service's own origin", not foreign, str(foreign[:5]))
    browser.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    api = Api(a.url)
    with sync_playwright() as pw:
        for vp in ((1440, 900), (390, 844)):
            build_fleet(api)
            try:
                drive(pw, a.url, api, vp, a.out)
            except Exception as e:  # noqa: BLE001
                check(f"{vp} crashed", False, f"{type(e).__name__}: {e}"[:300])
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    for name, _, detail in failed:
        print(f"FAILED {name}: {detail}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
