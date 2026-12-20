#!/bin/bash
# Rules for demo.scenario: the advanced pack, the bundled YARA marker rule, and one IOC address.
set -euo pipefail
./rustinel rules install linux-advanced
cat > config.toml <<'TOML'
[scanner]
sigma_rules_path = "rules/current/sigma"
yara_rules_path = "rules/yara"

[ioc]
ips_path = "rules/ioc/ips.txt"
TOML
echo '203.0.113.1;C2 endpoint' >> rules/ioc/ips.txt
# A harmless binary that carries the marker the bundled YARA rule looks for.
cp "$(readlink -f /bin/true)" /tmp/payload
printf RUSTINEL_TEST_MARKER >> /tmp/payload
