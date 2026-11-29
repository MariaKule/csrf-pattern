"""Проверка гипотезы: сколько стоит создание httpx.AsyncClient (Gateway
создаёт его дважды на каждый легитимный запрос).
Запуск: python3 tools/bench_client.py"""
import asyncio
import time

import httpx


async def main(n=200):
    t0 = time.perf_counter()
    for _ in range(n):
        async with httpx.AsyncClient():
            pass
    dt = (time.perf_counter() - t0) / n * 1000
    print(f"создание и закрытие httpx.AsyncClient: {dt:.2f} мс на клиент "
          f"(n={n}); на запрос Gateway создаёт 2 клиента")

asyncio.run(main())
