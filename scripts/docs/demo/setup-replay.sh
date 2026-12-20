#!/bin/bash
# Configs for replay.scenario: the bundled demo rules, and the advanced pack as the candidate.
set -euo pipefail
./rustinel rules install linux-advanced
printf '[scanner]\nsigma_rules_path = "rules/current/sigma"\n' > candidate.toml
