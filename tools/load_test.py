"""Ступенчатое нагрузочное тестирование (asyncio + httpx).

Виды нагрузки:
  direct          POST прямо в protected-app (базовая линия, без паттерна)
  gateway_legit   POST через Gateway с валидным токеном
  gateway_attack  POST через Gateway без токена (все блокируются, 403)

Пример:
  kubectl -n csrf-pattern port-forward svc/protected-app 8001:8000 &
  python3 tools/load_test.py --gateway http://127.0.0.1:30080 \
      --direct http://127.0.0.1:8001 --levels 1,2,4,8,16,32 --duration 20
Генератор нагрузки работает на той же ВМ, что и кластер: это занижает
пропускную способность и должно быть отмечено в тексте работы.
"""
import argparse
import asyncio
import csv
import os
import statistics
import time

import httpx

from common import SCENARIOS, cookie_header, login, percentile


async def worker(client, url, kwargs, stop_at, warm_until, lat, codes):
    while True:
        now = time.perf_counter()
        if now >= stop_at:
            return
        try:
            t0 = time.perf_counter()
            r = await client.post(url, **kwargs)
            dt = time.perf_counter() - t0
            code = r.status_code
        except httpx.HTTPError:
            dt, code = None, "ERR"
        if t0 >= warm_until:
            codes[code] = codes.get(code, 0) + 1
            if dt is not None:
                lat.append(dt)


async def run_level(kind, base, direct, session, token, conc, duration, warmup):
    path, body = SCENARIOS["scenario1_change_password"]
    if kind == "direct":
        url, kwargs = direct.rstrip("/") + path, {"json": body}
    elif kind == "gateway_legit":
        url = base.rstrip("/") + path
        kwargs = {"json": body, "headers": {
            "X-CSRF-Token": token,
            "Cookie": cookie_header(session_id=session,
                                    **{"XSRF-TOKEN": token})}}
    elif kind == "gateway_attack":
        url = base.rstrip("/") + path
        kwargs = {"json": body}
    else:
        raise ValueError(kind)
    lat, codes = [], {}
    limits = httpx.Limits(max_connections=conc * 2,
                          max_keepalive_connections=conc * 2)
    async with httpx.AsyncClient(limits=limits, timeout=10) as client:
        start = time.perf_counter()
        warm_until = start + warmup
        stop_at = warm_until + duration
        await asyncio.gather(*[
            worker(client, url, kwargs, stop_at, warm_until, lat, codes)
            for _ in range(conc)])
    n = sum(codes.values())
    err = codes.get("ERR", 0)
    return {"kind": kind, "concurrency": conc, "duration_s": duration,
            "requests": n, "rps": round(n / duration, 1), "errors": err,
            "codes": str(codes),
            "p50_ms": round(percentile(lat, 50) * 1000, 2),
            "p95_ms": round(percentile(lat, 95) * 1000, 2),
            "p99_ms": round(percentile(lat, 99) * 1000, 2)}


async def main(a):
    session, token = login(a.gateway)
    kinds = a.kinds.split(",")
    if "direct" in kinds and not a.direct:
        raise SystemExit("для kind=direct нужен --direct")
    rows = []
    for conc in [int(x) for x in a.levels.split(",")]:
        for run in range(1, a.repeats + 1):
            for kind in kinds:
                row = await run_level(kind, a.gateway, a.direct, session,
                                      token, conc, a.duration, a.warmup)
                row["run"] = run
                rows.append(row)
                print(f"{kind:15} c={conc:<3} run={run} rps={row['rps']:>8} "
                      f"p50={row['p50_ms']:>7} p95={row['p95_ms']:>7} "
                      f"p99={row['p99_ms']:>7} err={row['errors']} "
                      f"{row['codes']}")
                await asyncio.sleep(2)       # пауза между ступенями
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"\nТаблица сохранена: {a.out}")

    def agg(kind, conc, key):
        v = [r[key] for r in rows
             if r["kind"] == kind and r["concurrency"] == conc]
        return (statistics.median(v), min(v), max(v)) if v else None

    print(f"\nМедиана по {a.repeats} запускам (мин..макс):")
    for conc in sorted({r["concurrency"] for r in rows}):
        for kind in kinds:
            rps, p50, p95 = (agg(kind, conc, k)
                             for k in ("rps", "p50_ms", "p95_ms"))
            print(f"  {kind:15} c={conc:<3} rps={rps[0]:.1f} "
                  f"({rps[1]:.1f}..{rps[2]:.1f})  p50={p50[0]:.2f} "
                  f"({p50[1]:.2f}..{p50[2]:.2f})  p95={p95[0]:.2f} "
                  f"({p95[1]:.2f}..{p95[2]:.2f})")
    print("\nПрирост задержки от паттерна по медианам "
          "(gateway_legit - direct), мс:")
    for conc in sorted({r["concurrency"] for r in rows}):
        g50, d50 = agg("gateway_legit", conc, "p50_ms"), agg("direct", conc, "p50_ms")
        g95, d95 = agg("gateway_legit", conc, "p95_ms"), agg("direct", conc, "p95_ms")
        if g50 and d50:
            print(f"  c={conc:<3} Δp50={g50[0] - d50[0]:.2f}  "
                  f"Δp95={g95[0] - d95[0]:.2f}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--gateway", default="http://127.0.0.1:30080")
    p.add_argument("--direct", default=None)
    p.add_argument("--kinds", default="direct,gateway_legit,gateway_attack")
    p.add_argument("--levels", default="1,2,4,8,16,32")
    p.add_argument("--duration", type=int, default=20)
    p.add_argument("--warmup", type=int, default=3)
    p.add_argument("--repeats", type=int, default=1,
                   help="число повторов каждой ступени (рекомендуется 3-5)")
    p.add_argument("--out", default="results/load_results.csv")
    asyncio.run(main(p.parse_args()))
