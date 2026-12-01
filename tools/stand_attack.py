"""Имитация CSRF-атак по сценариям 1 и 2 на стенде и проверка эффективности.

Запуск (на ВМ, после deploy.sh):
  export CSRF_SECRET_KEY=$(kubectl -n csrf-pattern get secret csrf-secret \
      -o jsonpath='{.data.CSRF_SECRET_KEY}' | base64 -d)
  kubectl -n csrf-pattern port-forward svc/protected-app 8001:8000 &
  python3 tools/stand_attack.py --gateway http://127.0.0.1:30080 \
      --direct http://127.0.0.1:8001 --repeat 100
Динамика для Grafana:
  python3 tools/stand_attack.py --gateway http://127.0.0.1:30080 \
      --timeline 60,60,60 --rps 5
"""
import argparse
import datetime
import json
import os
import sys
import time

import httpx

from common import (SCENARIOS, blocked_by_reason, cookie_header, forge_token,
                    login, read_metrics)

TTL_DEFAULT = 3600


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds")


def build_attacks(gateway, secret):
    """Возвращает {имя: (функция(session, token)->headers, причина)}."""
    foreign_session, foreign_token = login(gateway)   # «другой пользователь»

    def no_token(s, t):
        return {}

    def cookie_only(s, t):          # браузер жертвы, заголовка нет
        return {"Cookie": cookie_header(session_id=s, **{"XSRF-TOKEN": t})}

    def header_only(s, t):
        return {"Cookie": cookie_header(session_id=s), "X-CSRF-Token": t}

    def mismatch(s, t):
        other = forge_token(secret, s, 0) if secret else "0" * 32 + ".1." + "0" * 64
        return {"Cookie": cookie_header(session_id=s, **{"XSRF-TOKEN": t}),
                "X-CSRF-Token": other}

    def foreign(s, t):
        return {"Cookie": cookie_header(session_id=s,
                                        **{"XSRF-TOKEN": foreign_token}),
                "X-CSRF-Token": foreign_token}

    def garbage(s, t):
        return {"Cookie": cookie_header(session_id=s,
                                        **{"XSRF-TOKEN": "garbage"}),
                "X-CSRF-Token": "garbage"}

    attacks = {
        "no_token": (no_token, "missing"),
        "cookie_only": (cookie_only, "missing"),
        "header_only": (header_only, "missing"),
        "mismatch": (mismatch, "mismatch"),
        "foreign_session": (foreign, "invalid"),
        "garbage": (garbage, "invalid"),
    }
    if secret:
        def expired(s, t):
            old = forge_token(secret, s, TTL_DEFAULT + 60)
            return {"Cookie": cookie_header(session_id=s,
                                            **{"XSRF-TOKEN": old}),
                    "X-CSRF-Token": old}
        attacks["expired"] = (expired, "invalid")
    else:
        print("ПРЕДУПРЕЖДЕНИЕ: CSRF_SECRET_KEY не задан, вариант 'expired' "
              "не выполняется (НЕ ПРОВЕРЕНО).", file=sys.stderr)
    return attacks


def run(args):
    secret = os.environ.get("CSRF_SECRET_KEY")
    gw = args.gateway.rstrip("/")
    session, token = login(gw)
    print(f"\n>>> SESSION: {session} <<<")
    print(f">>> TOKEN: {token} <<<\n")
    attacks = build_attacks(gw, secret)
    started = now_iso()
    m0 = read_metrics(gw)
    results = []

    with httpx.Client(base_url=gw, timeout=10) as c:
        for sc_name, (path, body) in SCENARIOS.items():
            for atk, (build, reason) in attacks.items():
                blocked = reason_ok = 0
                for _ in range(args.repeat):
                    r = c.post(path, json=body, headers=build(session, token))
                    if r.status_code == 403:
                        blocked += 1
                        if r.json().get("detail") == f"CSRF check failed: {reason}":
                            reason_ok += 1
                results.append({"scenario": sc_name, "attack": atk,
                                "sent": args.repeat, "blocked_403": blocked,
                                "reason_as_expected": reason_ok,
                                "expected_reason": reason})
            # контроль: легитимные запросы
            ok = 0
            for _ in range(args.repeat):
                r = c.post(path, json=body,
                           headers={"X-CSRF-Token": token,
                                    "Cookie": cookie_header(
                                        session_id=session,
                                        **{"XSRF-TOKEN": token})})
                ok += r.status_code == 200
            results.append({"scenario": sc_name, "attack": "LEGITIMATE",
                            "sent": args.repeat, "passed_200": ok})

    # Контроль подделки токена: свежий токен, подписанный тем же способом,
    # обязан приниматься. Иначе результат 'expired' не доказывает истечение
    # срока (запрос мог быть отклонён из-за неверной подписи).
    forge_control = None
    if secret:
        path0, body0 = SCENARIOS["scenario1_change_password"]
        fresh = forge_token(secret, session, 0)
        with httpx.Client(base_url=gw, timeout=10) as c:
            codes = [c.post(path0, json=body0, headers={
                "X-CSRF-Token": fresh,
                "Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": fresh})}
            ).status_code for _ in range(20)]
        forge_control = {"sent": 20, "passed_200": codes.count(200)}

    baseline = []
    if args.direct:
        with httpx.Client(base_url=args.direct.rstrip("/"), timeout=10) as c:
            for sc_name, (path, body) in SCENARIOS.items():
                ok = sum(c.post(path, json=body).status_code == 200
                         for _ in range(args.repeat))
                baseline.append({"scenario": sc_name, "sent": args.repeat,
                                 "executed_200": ok})

    m1 = read_metrics(gw)
    d0, d1 = blocked_by_reason(m0), blocked_by_reason(m1)
    delta = {k: d1.get(k, 0) - d0.get(k, 0) for k in d1}
    finished = now_iso()

    print(f"\nОкно эксперимента (UTC): {started} .. {finished}\n")
    print(f"{'сценарий':28} {'атака':16} {'отправлено':>10} {'403':>6} "
          f"{'причина ок':>10}")
    total_atk = total_blocked = fb = leg = 0
    for r in results:
        if r["attack"] == "LEGITIMATE":
            fb += r["sent"] - r["passed_200"]
            leg += r["sent"]
            print(f"{r['scenario']:28} {'легитимные':16} {r['sent']:>10} "
                  f"{'200: ' + str(r['passed_200']):>6}")
        else:
            total_atk += r["sent"]
            total_blocked += r["blocked_403"]
            print(f"{r['scenario']:28} {r['attack']:16} {r['sent']:>10} "
                  f"{r['blocked_403']:>6} {r['reason_as_expected']:>10}")
    print(f"\nПоддельные запросы: {total_blocked}/{total_atk} заблокировано "
          f"({100 * total_blocked / max(total_atk, 1):.1f} %)")
    print(f"Легитимные запросы: ложных блокировок {fb} из {leg}")
    print(f"Прирост gateway_csrf_blocked_total по причинам: {delta}")
    print(f"Сумма прироста: {sum(delta.values()):.0f} "
          f"(ожидается {total_blocked})")
    if forge_control:
        print(f"Контроль подписи (свежий токен, собранный скриптом): "
              f"принято {forge_control['passed_200']}/{forge_control['sent']}"
              " (должно быть 20/20, иначе 'expired' не доказан)")
    if baseline:
        print("\nБазовая линия без паттерна (прямой вызов protected-app):")
        for b in baseline:
            print(f"  {b['scenario']}: выполнено {b['executed_200']}/{b['sent']}")

    out = {"started_utc": started, "finished_utc": finished,
           "repeat": args.repeat, "results": results,
           "baseline_direct": baseline, "forge_control": forge_control, "blocked_delta_by_reason": delta}
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"\nРезультат сохранён: {args.out}")


def timeline(args):
    """Фазы: легитимные -> атаки -> легитимные. Для графиков Grafana."""
    secret = os.environ.get("CSRF_SECRET_KEY")
    gw = args.gateway.rstrip("/")
    session, token = login(gw)
    durations = [int(x) for x in args.timeline.split(",")]
    labels = ["легитимные", "атака (cookie без заголовка)", "легитимные"]
    path, body = SCENARIOS["scenario1_change_password"]
    legit = {"X-CSRF-Token": token,
             "Cookie": cookie_header(session_id=session,
                                     **{"XSRF-TOKEN": token})}
    attack = {"Cookie": cookie_header(session_id=session,
                                      **{"XSRF-TOKEN": token})}
    log = []
    with httpx.Client(base_url=gw, timeout=10) as c:
        for dur, label, hdr in zip(durations, labels,
                                   [legit, attack, legit]):
            t0 = now_iso()
            print(f"[{t0}] фаза: {label}, {dur} с, {args.rps} запр/с")
            end = time.time() + dur
            codes = {}
            while time.time() < end:
                r = c.post(path, json=body, headers=hdr)
                codes[r.status_code] = codes.get(r.status_code, 0) + 1
                time.sleep(1 / args.rps)
            print(f"   коды ответов: {codes}")
            log.append({"phase": label, "start_utc": t0,
                        "seconds": dur, "codes": codes})
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(log, f, ensure_ascii=False, indent=2)
    print(f"Журнал фаз сохранён: {args.out}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--gateway", default="http://127.0.0.1:30080")
    p.add_argument("--direct", default=None,
                   help="адрес protected-app напрямую (базовая линия)")
    p.add_argument("--repeat", type=int, default=100)
    p.add_argument("--timeline", default=None,
                   help="длительности трёх фаз в секундах, например 60,60,60")
    p.add_argument("--rps", type=float, default=5)
    p.add_argument("--out", default="results/attack_results.json")
    a = p.parse_args()
    if a.timeline:
        if a.out == "results/attack_results.json":
            a.out = "results/timeline.json"
        timeline(a)
    else:
        run(a)
