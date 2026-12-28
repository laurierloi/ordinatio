#!/usr/bin/env bash
# Runs an agent in a container that holds one slice and nothing else of yours.
#
#   deploy/agent/run.sh <slice> <agent> [option]... -- <command> [<argument>]...
#
#     --image <image>       what it runs in (ord-agent, see Dockerfile)
#     --allow <host>        a host it may reach over HTTPS; repeat it for more. Without any, it
#                           has no network at all
#     --env <NAME>          passes on one variable of yours, such as ANTHROPIC_API_KEY
#     --read <folder>       a folder that it may read, such as your code; repeat it for more
#
# For example:
#   deploy/agent/run.sh ord-work agent:worker --allow api.anthropic.com --env ANTHROPIC_API_KEY \
#     --read ~/code/ordinatio -- claude -p --permission-mode acceptEdits "Follow the story ..."
#
# The container has no `ord`, no sign-in and no home folder of yours. Mounting and pushing happen
# out here, with the rights of <agent>. So whatever the agent is told to do, it can change
# only what <agent> may change, and tell only the hosts that you allow.
#
# It still knows what you pass with --env, and could send the slice to an allowed host.
# Give it a key of its own with a spending limit.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
usage() { sed -n '2,18s/^# \{0,1\}//p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
slice=$1 agent=$2 image=ord-agent hosts=() options=()
shift 2
[[ $agent == agent:* ]] || { echo "\`$agent\` is not an agent. In a container, only an agent's rights make sense." >&2; exit 2; }
while [ $# -gt 0 ] && [ "$1" != -- ]; do
  [ $# -ge 2 ] || usage
  case $1 in
    --image) image=$2 ;;
    --allow)
      [[ $2 =~ ^[A-Za-z0-9.-]+$ ]] || { echo "\`$2\` is not a host name." >&2; exit 2; }
      hosts+=("$2") ;;
    --env) options+=(-e "$2") ;;
    --read) d=$(cd "$2" && pwd -P); options+=(-v "$d:/read/$(basename "$d"):ro") ;;
    *) usage ;;
  esac
  shift 2
done
[ $# -ge 2 ] || usage
shift

work=$(mktemp -d "${TMPDIR:-/tmp}/ord-agent.XXXXXX")
id=$(basename "$work" | tr . - | tr '[:upper:]' '[:lower:]')-$$
mkdir "$work/slice" "$work/proxy"
stored=''
clean() {
  docker rm -f "$id" "$id-proxy" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  if [ -n "$stored" ]; then
    chmod -R u+w "$work" && rm -rf "$work"
  else
    echo "The folder $work/slice was kept. To store it: ord push $work/slice" >&2
  fi
}
trap clean EXIT
trap 'exit 130' INT TERM

ord mount "$slice" "$work/slice" --as "$agent" >&2

net=none
if [ ${#hosts[@]} -gt 0 ]; then
  cp "$here/proxy.py" "$work/proxy/"
  chmod -R a+rX "$work/proxy"
  chmod a+x "$work"
  # An internal network has no route out. Only the proxy is in both.
  docker network create --internal "$id" >/dev/null
  docker create --name "$id-proxy" --cap-drop ALL --security-opt no-new-privileges --read-only \
    --user 65534:65534 -v "$work/proxy:/proxy:ro" python:3.13-alpine python -I /proxy/proxy.py "${hosts[@]}" >/dev/null
  docker network connect "$id" "$id-proxy"
  docker start "$id-proxy" >/dev/null
  for _ in $(seq 50); do
    docker exec "$id-proxy" python -c 'import socket; socket.create_connection(("127.0.0.1", 8888))' 2>/dev/null && break
    sleep 0.1
  done
  net=$id
  proxy=http://$(docker inspect -f "{{(index .NetworkSettings.Networks \"$id\").IPAddress}}" "$id-proxy"):8888
  for v in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy; do options+=(-e "$v=$proxy"); done
fi

# There is no name server either, because looking up a name can carry data out.
status=0
docker run --rm --name "$id" --network "$net" --dns 127.0.0.1 --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 4g --read-only \
  --tmpfs /tmp:exec,mode=1777 --tmpfs /home/agent:exec,mode=1777 -e HOME=/home/agent -e LANG=C.UTF-8 \
  -v "$work/slice:/work" -w /work ${options[@]+"${options[@]}"} "$image" "$@" || status=$?

# Out here, with the rights that the folder was mounted with.
if ord push "$work/slice"; then stored=yes; fi
[ -n "$stored" ] || status=1
exit "$status"
