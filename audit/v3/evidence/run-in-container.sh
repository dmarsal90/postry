#!/bin/bash
# usage: run.sh <tree-dir> <node-image> <cmd...>
# Copies the tree to a new volume, resets the disposable database and runs with loopback only.
tree=$1; img=$2; shift 2
vol="postry-v3-src-$(date +%s%N)"
docker volume create "$vol" >/dev/null
tar c -C "$tree" --exclude=.git --exclude=.env . | docker run -i --network none --name "${vol}-copy" -v "$vol":/w node:22-alpine tar x -C /w
docker exec postry-v3-pg psql -q -U postry -d postgres -c 'DROP DATABASE IF EXISTS postry_test WITH (FORCE)' -c 'CREATE DATABASE postry_test'
timeout 900 docker run --name "${vol}-run" --network container:postry-v3-pg --memory 1g --cpus 2 --pids-limit 512 \
  -v "$vol":/w:ro -w /w --tmpfs /tmp:size=512m \
  -e POSTRY_TEST_POSTGRES_URL=postgres://postry@127.0.0.1:5432/postry_test "$img" "$@"
