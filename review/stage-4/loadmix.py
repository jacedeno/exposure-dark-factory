"""Diagnostic: which request kinds make 50-in-flight latency exceed 0.5 s on a played 606 quarter."""
import concurrent.futures, random, sys, time
import httpx
sys.path.insert(0, "/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test")
import world_4 as w
url = sys.argv[1]
q = w.make_quarter(606, profile="interrupted", **w.largest("interrupted"))
http = w.Http(url); world = w.World(q, http, 4); world.play()
print("played, slowest", round(http.slowest, 3), flush=True)
high, deps = world.accepted, sorted(world.deployments)
advs = sorted(a for a in world.advisories if a not in world.gone)
rng = random.Random(5)
def job(kind):
    day = rng.randint(0, high)
    if kind == "asof": return ("GET", "/exposures", {"as_of": day, "limit": 500}, world.ops)
    if kind == "known": return ("GET", "/exposures", {"as_of": day, "known": rng.randint(day, high), "limit": 500}, world.ops)
    if kind == "ksum": return ("GET", "/summary", {"as_of": day, "known": rng.randint(day, high)}, world.ops)
    if kind == "dep": return ("GET", f"/deployments/{rng.choice(deps)}", {"as_of": day}, world.ops)
    if kind == "now": return ("GET", "/exposures", {"limit": 500}, world.ops)
    if kind == "late":
        d = rng.choice(deps); pk = world.reported[d] or {}
        return ("POST", f"/deployments/{d}/scans", {"day": high - 14, "packages": [{**world.named(p), "version": v} for p, v in sorted(pk.items())]}, world.scanner)
    if kind == "amend": return ("POST", f"/advisories/{rng.choice(advs)}/amendments", {"day": high, "severity": rng.randint(0, 100)}, world.feed)
used = set()
def fresh(path):
    while True:
        a = rng.randint(0, high - 1); k = rng.randint(a, high - 1)
        if (a, k, path) not in used:
            used.add((a, k, path)); return {"as_of": a, "known": k}
def rjob(kind):
    if kind == "known": return ("GET", "/exposures", {**fresh("/exposures"), "limit": 500}, world.ops)
    if kind == "ksum": return ("GET", "/summary", fresh("/summary"), world.ops)
    return job(kind)
def fire(j):
    m, p, data, tok = j
    with httpx.Client(base_url=url, timeout=10) as c:
        hd = {"Authorization": f"Bearer {tok}"}
        t = time.monotonic()
        if m == "GET": r = c.get(p, params=data, headers=hd)
        else:
            hd["Idempotency-Key"] = f"diag-{time.monotonic_ns()}-{rng.random()}"
            r = c.post(p, json=data, headers=hd)
        return time.monotonic() - t, r.status_code
def run(label, mix, n=300, inflight=50, make=None):
    jobs = [(make or job)(rng.choice(mix)) for _ in range(n)]
    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(inflight) as ex: res = list(ex.map(fire, jobs))
    ts = sorted(t for t, _ in res)
    print(f"{label:38s} n={n} in-flight={inflight} wall={time.monotonic()-t0:5.1f}s median={ts[len(ts)//2]:.3f} p95={ts[int(len(ts)*.95)]:.3f} max={ts[-1]:.3f} statuses={sorted({s for _, s in res})}", flush=True)
for label, mix in (("as_of exposures only", ["asof"]), ("deployments as_of only", ["dep"]),
                   ("known exposures only", ["known"]), ("known summary only", ["ksum"]),
                   ("as_of + deployments (stage-3 like)", ["asof", "asof", "dep", "dep", "ksum"]),
                   ("reads + late scans", ["asof", "dep", "late"]), ("reads + amendments", ["asof", "dep", "amend"]),
                   ("as_of exposures only, again", ["asof"]), ("one at a time: known", ["known"])):
    run(label, mix, inflight=1 if "one at a time" in label else 50, n=60 if "one at a time" in label else 300)
# director, after D-100: pairs at random over the whole quarter, each used once (every known read cold)
for label, mix in (("fresh random pairs: known exposures", ["known"]), ("fresh random pairs: known summary", ["ksum"]),
                   ("fresh random pairs: all kinds", ["known", "known", "ksum", "ksum", "asof", "dep", "late", "amend"])):
    run(label, mix, n=500, make=rjob)
