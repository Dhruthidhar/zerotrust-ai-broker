#!/usr/bin/env bash
# Loading screen for the background jobs: PyTorch download and the live Gemma benign run.
# Prints one status block every 15 s; exits when the download is complete.
WHEEL="$(dirname "$0")/wheels/torch-2.11.0+cu128-cp312-cp312-win_amd64.whl"
TOTAL=2753189216
LIVE_LOG="${1:-}"
LIVE_TOTAL=25
spin='|/-\'
prev=0; i=0
while true; do
  size=$(stat -c %s "$WHEEL" 2>/dev/null || echo 0)
  pct=$(( size * 1000 / TOTAL ))                       # tenths of a percent
  fill=$(( pct / 25 ))                                  # 40-char bar
  bar=$(printf '%*s' "$fill" '' | tr ' ' '#')$(printf '%*s' $((40 - fill)) '' | tr ' ' '.')
  speed=$(( (size - prev) / 15 / 1024 ))                # KB/s over the last tick
  prev=$size
  if [ "$speed" -gt 0 ]; then eta=$(( (TOTAL - size) / 1024 / speed )); eta_s="$((eta / 60)) min $((eta % 60)) s"; else eta_s="waiting for connection"; fi
  c=${spin:i++%4:1}
  echo "──────────────── $(date +%H:%M:%S) ────────────────"
  printf ' %s PyTorch download [%s] %d.%d%%  %d MB of 2626 MB  %d KB/s  ETA %s\n' "$c" "$bar" $((pct / 10)) $((pct % 10)) $((size / 1048576)) "$speed" "$eta_s"
  if [ -n "$LIVE_LOG" ] && [ -f "$LIVE_LOG" ]; then
    done_n=$(grep -c '^user_task' "$LIVE_LOG" 2>/dev/null || echo 0)
    lfill=$(( done_n * 40 / LIVE_TOTAL ))
    lbar=$(printf '%*s' "$lfill" '' | tr ' ' '#')$(printf '%*s' $((40 - lfill)) '' | tr ' ' '.')
    printf ' %s Live Gemma check [%s] %d of %d normal tasks\n' "$c" "$lbar" "$done_n" "$LIVE_TOTAL"
  fi
  if [ "$size" -ge "$TOTAL" ]; then echo " ✓ PyTorch download complete"; break; fi
  sleep 15
done
