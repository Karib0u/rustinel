#!/bin/bash
# For hot-reload.scenario: a draft rule that is not in the rules folder yet.
set -euo pipefail
cat > download.yml <<'YAML'
title: Download to /tmp
id: 5a3f7c1e-2b64-4c0e-9d52-7e1f0a9b8c33
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/curl'
    CommandLine|contains: '/tmp/'
  condition: selection
level: medium
YAML
