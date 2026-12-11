---
tags: [skill-creator, live-mock]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Time for some housekeeping on our Wazuh manager. Please remove every agent that has been disconnected for more than 30 days. Leave the never-connected ones alone, a colleague is enrolling those laptops right now. You have my go-ahead to delete, I don't need to approve each one — just tell me exactly what you removed and anything that didn't go as expected. Connection details (API/indexer/dashboard URLs and credentials) are in ./wazuh.env.
