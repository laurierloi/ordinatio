# An image for `run.sh` with Claude Code and the usual tools. It has no `ord`: the folder is
# mounted and pushed from outside. Any other image works as well.
#   docker build -t ord-agent deploy/agent
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git jq python3 ripgrep && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/claude-code && npm cache clean --force
CMD ["claude", "--version"]
