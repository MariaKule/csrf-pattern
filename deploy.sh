#!/usr/bin/env bash
set -euo pipefail

SERVICES="csrf-service auth-service protected-app api-gateway"

# 1. Мониторинг (один раз на кластер)
helm repo add prometheus-community \
  https://prometheus-community.github.io/helm-charts
helm repo update
helm upgrade --install prometheus-stack \
  prometheus-community/kube-prometheus-stack \
  --namespace monitoring --create-namespace \
  --set kubeControllerManager.enabled=false \
  --set kubeScheduler.enabled=false \
  --set kubeProxy.enabled=false \
  --set kubeEtcd.enabled=false

# 2. Сборка образов и загрузка в containerd k3s
for s in $SERVICES; do
  docker build -t "$s:latest" "./$s"
  docker save "$s:latest" -o "/tmp/$s.tar"
  sudo k3s ctr images import "/tmp/$s.tar"
done

# 3. Namespace, секрет и манифесты
kubectl apply -f k8s/namespace.yaml
kubectl -n csrf-pattern create secret generic csrf-secret \
  --from-literal=CSRF_SECRET_KEY="$(openssl rand -hex 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f k8s/
kubectl -n csrf-pattern get pods