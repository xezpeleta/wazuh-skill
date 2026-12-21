---
tags: [skill-creator, live-mock]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Our CISO wants a vulnerability exposure summary from Wazuh for Monday: how many vulnerabilities by severity, which hosts are most at risk, and what we should patch first. Also, are we affected by regreSSHion (CVE-2024-6387), and on which hosts? Read-only, don't change anything. Connection details are in ./wazuh.env.
