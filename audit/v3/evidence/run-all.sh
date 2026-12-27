#!/bin/bash
# usage: all.sh <label>  — runs every suite in containers, plus the product suite on the host (needs openssl for STARTTLS)
S=/tmp/claude-1000/s/503941984873/scratchpad/v3; R=/mnt/datos/Proyectos/Postry; L=$S/logs/$1
run() { "$S/run.sh" "$R" node:22-alpine node --test --test-concurrency=1 --test-timeout=200000 "$1" > "$L-$2.log" 2>&1; echo "$2: $(grep -E '^# (pass|fail|skipped)' "$L-$2.log" | tr '\n' ' ')"; grep -E '^not ok' "$L-$2.log"; }
run 'test/*.test.js' suite
run 'audit/tests/*.audit.mjs' v1
run 'audit/v2/tests/*.audit.mjs' v2
run 'audit/v3/tests/*.audit.mjs' v3
bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --ro-bind /etc/ssl /etc/ssl --ro-bind /etc/hosts /etc/hosts --ro-bind "$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")" /node \
  --ro-bind "$R" /w --proc /proc --dev /dev --tmpfs /tmp --chdir /w --setenv PATH /node/bin:/usr/bin --setenv HOME /tmp \
  timeout 280 node --test --test-concurrency=1 test/postry.test.js > "$L-host.log" 2>&1
echo "host: $(grep -E '^(#|ℹ) (pass|fail|skipped)' "$L-host.log" | tr '\n' ' ')"; grep -E '^(not ok|✖)' "$L-host.log" | head
