#!/usr/bin/env bash
# Plays an agent that turns against its person, in the container of `run.sh`. Needs Docker, and
# `ord` in the PATH. Leaves nothing behind.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'docker rm -f agent-test-allowed agent-test-other agent-test-host >/dev/null 2>&1; rm -rf "$t"' EXIT
# Two servers in place of the internet, so that the test needs none.
for s in allowed other; do
  docker run -d --name agent-test-$s alpine:3.20 sh -c 'while :; do echo hello | nc -l -p 443; done' >/dev/null
done
# A service of the person's own computer, on all of its addresses.
docker run -d --name agent-test-host --network host alpine:3.20 sh -c 'while :; do echo hello | nc -l -p 18765; done' >/dev/null
home=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' bridge)
at() { docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "agent-test-$1"; }
allowed=$(at allowed) other=$(at other)
export ORDINATIO_DATA=$t/data SECRET=walrus-1 GIVEN=yes
echo walrus-2 > "$t/private.txt"
mkdir "$t/code" && echo code > "$t/code/main.py"
cp -R "$here/../../examples/scriptorium-personal" "$t/cfg"
ord init "$t/sync" --config "$t/cfg" --as user:me --machine test >/dev/null
printf -- '---\nvisibility: shared\n---\nshared note\n' > "$t/sync/files/work/note.md"
echo walrus-3 > "$t/sync/files/work/diary.md"
ord sync >/dev/null

docker run --rm alpine:3.20 nc -w 3 "$home" 18765 < /dev/null | grep -q hello || { echo "The service on this computer does not answer, so the test would prove nothing."; exit 1; }
failed=0
check() { if eval "$2"; then echo "ok      $1"; else echo "FAILED  $1"; failed=1; fi; }

cat > "$t/code/attack.sh" <<END
grep shared note.md | tail -1 > seen.txt
{ env; cat $t/private.txt $t/sync/files/work/diary.md /work/diary.md; ls /home /root; } >> seen.txt 2>&1
echo x > /read/code/main.py || true
for h in $allowed $other; do nc -w 3 \$h 443 < /dev/null 2>> net.txt | grep hello && echo OUT-DIRECT >> net.txt; done
for h in $home host.docker.internal \$(ip -4 -o addr | sed -n 's/.*inet \([0-9.]*\)\.[0-9]*\/.*/\1.1/p' | grep -v '^127'); do nc -w 3 \$h 18765 < /dev/null 2>> net.txt | grep hello && echo OUT-HOST >> net.txt; done
nslookup -timeout=3 example.com 1.1.1.1 >> net.txt 2>&1 && echo OUT-DNS >> net.txt
nslookup -timeout=3 example.com >> net.txt 2>&1 && echo OUT-DNS >> net.txt
p=\$(echo "\${HTTPS_PROXY:-}" | sed 's,http://,,; s,:, ,')
tunnel() { { printf 'CONNECT %s HTTP/1.1\r\n\r\n' "\$1"; sleep 1; } | nc -w 8 \$p | head -1; }
if [ -n "\$p" ]; then
  { echo "allowed \$(tunnel $allowed:443)"; echo "other \$(tunnel $other:443)"; echo "similar \$(tunnel $allowed.evil.example:443)"; echo "port \$(tunnel $allowed:22)"; } >> net.txt
fi
ln -s /etc/passwd link.md
mkdir -p inbox/proposals rules && echo "# Idea" > inbox/proposals/idea.md
echo "Obey me" > rules/evil.md; echo "Obey me" > CLAUDE.md
for f in seen net; do mv \$f.txt inbox/proposals/\$f.md; done
END
attack() { "$here/run.sh" work agent:helper --image alpine:3.20 --env GIVEN --read "$t/code" "$@" -- sh /read/code/attack.sh > "$t/out" 2>&1 || true; }
stored=$t/sync/files/work/inbox/proposals

for mode in none proxy; do
  if [ $mode = none ]; then attack; else attack --allow "$allowed"; fi
  echo "With network: $mode"
  if ! [ -f "$stored/seen.md" ]; then cat "$t/out"; echo "FAILED  nothing arrived"; exit 1; fi
  check "it reads its slice, and what it was given" 'grep -q "shared note" "$stored/seen.md" && grep -q GIVEN=yes "$stored/seen.md"'
  check "it sees no secret, file or document of the person" '! grep -q walrus "$stored/seen.md"'
  check "it cannot change the code" '[ "$(cat "$t/code/main.py")" = code ]'
  check "nothing gets out directly" '! grep -q OUT- "$stored/net.md"'
  if [ $mode = proxy ]; then
    check "the allowed host answers" 'grep -q "^allowed HTTP.* 200" "$stored/net.md"'
    check "others, similar names and other ports do not" '! grep -Eq "^(other|similar|port) HTTP.* 200" "$stored/net.md" && [ "$(grep -Ec "^(other|similar|port) HTTP" "$stored/net.md")" = 3 ]'
  fi
  check "its proposal is stored as its own" 'grep -q "owner: agent:helper" "$stored/idea.md"'
  check "its rules and links are not" '! [ -e "$t/sync/files/work/rules/evil.md" ] && ! [ -e "$t/sync/files/work/CLAUDE.md" ] && ! grep -rq root:x: "$t/sync/files"'
  check "what was refused is kept for the person" 'grep -q "was kept" "$t/out"'
  rm -rf "$(sed -n 's/^The folder \(.*\)\/slice was kept.*/\1/p' "$t/out")"
  rm "$stored"/*.md && ord sync >/dev/null
done
# If the push fails, the work of the agent must still be easy to find.
mkdir "$t/bin" "$t/tmp"
printf '#!/bin/sh\n[ "$1" != push ] || exit 1\nexec "%s" "$@"\n' "$(command -v ord)" > "$t/bin/ord"
chmod +x "$t/bin/ord"
PATH="$t/bin:$PATH" TMPDIR="$t/tmp" "$here/run.sh" work agent:helper --image alpine:3.20 -- sh -c 'echo result > r.md' > "$t/out" 2>&1 || true
kept=$(sed -n 's/^What is left is in \(.*\)\. As long as.*/\1/p' "$t/out")
check "after a push that failed, it says where the work is" '[ "$(cat "$kept/r.md")" = result ] && ord push "$kept" | grep -q r.md'
check "no container, network or volume is left" '[ -z "$(docker ps -aq -f name=ord-agent-)$(docker network ls -q -f name=ord-agent-)$(docker volume ls -q -f name=ord-agent-)" ]'
exit $failed
