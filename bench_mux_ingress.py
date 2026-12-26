"""Mux ingress vs FIFO, Preview-shaped hash work per item.
Criteria: mux authority p99 completion < FIFO, all authority
complete, shed stated. Beta bench, median authority p99 of 3."""
import hashlib, statistics, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pulpo.mux_ingress import MuxIngress, MuxPolicy

def work(item):
    return hashlib.sha256(item.encode() * 20).hexdigest()

def arrivals():
    items = [("noisy", "observation", f"obs-{i}") for i in range(20000)]
    items += [(f"agent-{i%20}", "evidence", f"ev-{i}") for i in range(2000)]
    items += [(f"agent-{i%20}", "authority", f"auth-{i}") for i in range(200)]
    return items

def pct(values, p):
    ordered = sorted(values)
    return ordered[min(len(ordered)-1, int(p/100*len(ordered)))]

for mode in ("FIFO", "MUX"):
    p99s = []
    for _ in range(3):
        items = arrivals(); auth = []; start = time.perf_counter()
        if mode == "FIFO":
            for agent, cls, item in items:
                work(item)
                if cls == "authority":
                    auth.append(time.perf_counter() - start)
            shed = 0
        else:
            mux = MuxIngress(MuxPolicy(observation_bound=100000,
                                       tolerance_s=1.0))
            for agent, cls, item in items:
                mux.submit(agent, cls, item)
            while True:
                nxt = mux.next()
                if nxt is None: break
                cls, agent, item = nxt
                work(item); mux.complete(cls)
                if cls == "authority":
                    auth.append(time.perf_counter() - start)
            shed = mux.shed_observation
        p99s.append(pct(auth, 99) * 1000)
    print(mode, f"authority p99 median {statistics.median(p99s):.2f}ms",
          f"runs {[round(x,2) for x in p99s]} shed {shed}")
