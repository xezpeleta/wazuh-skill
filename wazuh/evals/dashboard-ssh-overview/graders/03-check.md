---
type: llm
focus: trace
weight: 1
---

The dashboard includes a date_histogram over timestamp (failed SSH logins over time), a terms aggregation on data.srcip with size 10, a terms aggregation on a username field (data.srcuser or data.dstuser), and a terms aggregation on agent.name
