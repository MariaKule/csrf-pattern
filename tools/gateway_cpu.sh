#!/usr/bin/env bash
# Загрузка CPU процесса Gateway во время нагрузки (c=8, 20 с).
# Использование (из корня репозитория, venv активирован):
#   bash tools/gateway_cpu.sh before     или     bash tools/gateway_cpu.sh after
set -u
LABEL="${1:?укажи метку: before или after}"
mkdir -p results
POD_UID=$(kubectl -n csrf-pattern get pod -l app=api-gateway \
          -o jsonpath='{.items[0].metadata.uid}')
UID_US=$(echo "$POD_UID" | tr - _)
PID=""
for p in $(pgrep -f "uvicorn main:app"); do
  if grep -q -e "$UID_US" -e "$POD_UID" "/proc/$p/cgroup" 2>/dev/null; then
    PID=$p; break
  fi
done
if [ -z "$PID" ]; then echo "PID Gateway не найден (пришли вывод: pgrep -af uvicorn)"; exit 1; fi
echo "PID Gateway на хосте ВМ: $PID"
top -b -d 1 -n 28 -p "$PID" > "results/top_gw_${LABEL}.txt" &
TOP=$!
sleep 2
python3 tools/load_test.py --gateway http://127.0.0.1:30080 \
  --kinds gateway_legit --levels 8 --duration 20 --warmup 3 \
  --out "results/load_cpu_${LABEL}.csv" | tee "results/load_cpu_${LABEL}.txt"
wait "$TOP"
echo "Средняя загрузка CPU Gateway за время прогона (%, 100 = одно ядро):"
awk -v pid="$PID" '$1==pid && $9+0>0 {s+=$9; n++; if($9>m)m=$9}
  END{ if(n) printf "среднее %.0f, максимум %.0f (n=%d замеров с ненулевой загрузкой)\n", s/n, m, n; else print "ненулевых замеров нет" }' \
  "results/top_gw_${LABEL}.txt"
