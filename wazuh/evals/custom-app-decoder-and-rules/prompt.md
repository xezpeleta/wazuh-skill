---
tags: [skill-creator]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

We run an in-house Java app "payroll-api" on a few Ubuntu servers that already have Wazuh agents (manager is 4.12). It writes to /var/log/payroll/app.log, no syslog header. Lines look like:

2026-12-10 14:02:11,532 WARN [auth] LOGIN_FAILED user=jdoe ip=10.20.4.17 reason=bad_password
2026-12-10 14:02:15,004 INFO [auth] LOGIN_OK user=jdoe ip=10.20.4.17
2026-12-10 14:05:40,120 ERROR [admin] ROLE_CHANGE actor=mgarcia target=jdoe role=payroll_admin

I need Wazuh decoders + rules: alert on each failed login, a brute force alert when the same IP fails 6 times within 2 minutes, and every role change to payroll_admin should be high severity. I don't have API access from this machine, so just give me the files and the steps to deploy and test them.
