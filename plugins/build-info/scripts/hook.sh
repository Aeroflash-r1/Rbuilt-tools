#!/bin/sh
set -eu
PHASE="${1:-pre}"
echo "[plugin:build-info] phase=${PHASE} module=${RBUILD_MODULE:-unknown} variant=${RBUILD_VARIANT:-unknown} app=${RBUILD_APPLICATION_ID:-unknown}"
if [ "$PHASE" = "post" ] && [ -n "${RBUILD_ARTIFACT:-}" ]; then
  echo "[plugin:build-info] artifact=${RBUILD_ARTIFACT}"
fi
