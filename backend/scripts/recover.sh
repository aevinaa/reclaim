#!/usr/bin/env sh
set -eu
curl -fsS -X POST http://localhost:8080/api/recovery/declare
curl -fsS -X POST http://localhost:8080/api/recovery/vote/peer-1
curl -fsS -X POST http://localhost:8080/api/recovery/vote/peer-2
curl -fsS -X POST http://localhost:8080/api/recovery/vote/peer-3
