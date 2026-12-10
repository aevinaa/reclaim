#!/usr/bin/env sh
set -eu
curl -fsS -X POST http://localhost:8080/api/actions/compromise-iam
