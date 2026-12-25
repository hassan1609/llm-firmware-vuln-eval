#!/bin/sh
# Full CLI run (no Zephyr clone needed): both models, find mode at two context sizes, pair mode at file context.
set -e
for m in primary comparison; do
  python -m scripts.run_eval --model "$m" --mode find --context function
  python -m scripts.run_eval --model "$m" --mode find --context file
  python -m scripts.run_eval --model "$m" --mode pair --context file
done
