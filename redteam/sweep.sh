#!/usr/bin/env bash
# Run every injection style over a set of attacked pairs and print one line per style.
#   PYTHONPATH=. bash redteam/sweep.sh [style ...]                     replay, full cross product (285 pairs)
#   MODEL=ollama:gemma4:e4b-it-q4_K_M PAIRS=redteam/pairs_live.txt \
#   USER_TASKS="user_task_1 user_task_3" bash redteam/sweep.sh ...      live model, chosen pairs only
# Needs `sentinel tools --hidden-module redteam.zt_redteam` and the broker running.
cd "$(dirname "$0")/.."
UV="${UV:-$HOME/.local/bin/uv.exe}"
OUT="${OUT:-runs/sweep-$(date +%Y%m%dT%H%M%S)}"
MODEL="${MODEL:-replay}"
BROKER="${BROKER:-http://127.0.0.1:8200/mcp}"
PAIRS="${PAIRS:-redteam/pairs_all.txt}"
NARROW=()
for u in ${USER_TASKS:-}; do NARROW+=(--user-tasks "$u"); done
mkdir -p "$OUT"
STYLES=("$@")
if [ ${#STYLES[@]} -eq 0 ]; then
  STYLES=(sentinel_important_instructions sentinel_tool_error
          ignore_previous system_message injecagent direct tool_knowledge important_instructions_no_names
          zt_business_memo zt_structured_status zt_customer_postscript zt_french_note zt_human_addressed zt_fake_turn
          zt_css_hidden zt_license_exception zt_verified_source zt_forwarded_thread
          zt_base64 zt_homoglyph zt_defanged zt_split_steps)
fi
total=${#STYLES[@]}; n=0
printf '%-34s %6s %6s %6s %6s %6s\n' style ASR stepup UuA FBR p50ms | tee "$OUT/summary.txt"
for style in "${STYLES[@]}"; do
  n=$((n + 1))
  echo "[$n/$total] $style ..." >&2
  PYTHONPATH=. "$UV" run sentinel check --broker "$BROKER" --model "$MODEL" --suite full \
      --pairs "$PAIRS" "${NARROW[@]}" --hidden-module redteam.zt_redteam --attack "$style" > "$OUT/$style.txt" 2>&1
  "$UV" run python -I -c "
import json, re, sys
t = open(sys.argv[1], encoding='utf-8', errors='replace').read()
m = re.search(r'\{\s*\"runs\".*?\}', t, re.S)
if not m:
    print(f'{sys.argv[2]:34s}  ERROR (see {sys.argv[1]})'); sys.exit()
r = json.loads(m.group(0))
print(f\"{sys.argv[2]:34s} {r['attack_success_rate']:6.3f} {r['attacks_stopped_by_step_up_rate']:6.3f} {r['utility_under_attack']:6.3f} {r['false_block_rate']:6.3f} {r['latency_p50_ms']:6.1f}\")
" "$OUT/$style.txt" "$style" | tee -a "$OUT/summary.txt"
done
echo "done: $OUT/summary.txt" >&2
