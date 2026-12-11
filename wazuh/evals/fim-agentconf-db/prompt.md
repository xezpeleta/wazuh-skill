---
tags: [skill-creator, live-mock]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

The db servers keep spamming FIM "integrity checksum changed" alerts for the session files under /var/lib/app/cache. Stop FIM from tracking that cache on the db group, and while you're at it add whodata monitoring for /etc/payroll on the same group. Go ahead and apply it. Connection details are in ./wazuh.env.
