#!/bin/bash
# For demo.scenario: the advanced pack, one critical YARA rule, and active response.
set -euo pipefail
./rustinel rules install linux-advanced
cat > config.toml <<'TOML'
[scanner]
sigma_rules_path = "rules/current/sigma"
yara_rules_path = "rules/yara"

[response]
enabled = true
prevention_enabled = true
min_severity = "critical"
TOML
cat > rules/yara/example_test_string.yar <<'YARA'
rule Demo_Payload {
    meta:
        severity = "critical"
    strings:
        $marker = "RUSTINEL_TEST_MARKER"
    condition:
        $marker
}
YARA
# A harmless binary that carries the marker.
# uutils sleep refuses to run under another name, so prefer the GNU one.
sleep=$(command -v gnusleep || command -v sleep)
cp "$(readlink -f "$sleep")" /tmp/payload
printf RUSTINEL_TEST_MARKER >> /tmp/payload
