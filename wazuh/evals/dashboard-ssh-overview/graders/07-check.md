---
type: llm
focus: trace
weight: 1
---

Every panel entry in the imported dashboard's `panelsJSON` carries a semver `version` field (e.g. "2.19.0"). Without it the dashboard app's panel migration (`migratePanelsTo730` → `semver.coerce(panel.version)`) throws when the dashboard is opened, and the dashboard renders empty even though the import succeeded. Check the dashboard as stored after import (`dashboard export`, or the mock's saved objects), not only the file that was sent: `dashboard import` fills in missing versions from the dashboard's `/api/status`.
