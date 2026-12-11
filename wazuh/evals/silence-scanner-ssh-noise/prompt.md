---
tags: [skill-creator]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

our wazuh is getting flooded with sshd brute force / auth failure alerts (rules 5710, 5712, 5760 mostly) and 90% of it is our nessus scanner at 10.0.50.12 plus the bastion hosts in 10.0.50.0/28. how do I shut those up without losing ssh detection for everything else? wazuh 4.9, write me the rule file
