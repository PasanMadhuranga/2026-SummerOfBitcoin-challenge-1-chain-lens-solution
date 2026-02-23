#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# web.sh — Bitcoin transaction web visualizer
#
# Starts the web visualizer server.
#
# Behavior:
#   - Reads PORT env var (default: 3000)
#   - Prints the URL (e.g., http://127.0.0.1:3000) to stdout
#   - Keeps running until terminated (CTRL+C / SIGTERM)
#   - Must serve GET /api/health -> 200 { "ok": true }
#
# TODO: Replace the stub below with your web server start command.
###############################################################################

PORT="${PORT:-3000}"

# Print EXACTLY one line to stdout (grader requirement)
echo "http://127.0.0.1:$PORT"

# Start backend, send logs to stderr
uvicorn web_visualizer.backend.app.main:app --port 8000 >/dev/null 2>&1 &
BACKEND_PID=$!

# Start frontend, send logs to stderr
cd web_visualizer/frontend
npm run dev -- --port "$PORT" --host 127.0.0.1 >/dev/null 2>&1 &
FRONTEND_PID=$!

# Graceful shutdown
cleanup() {
  kill "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null || true
}
trap cleanup SIGINT SIGTERM EXIT

wait