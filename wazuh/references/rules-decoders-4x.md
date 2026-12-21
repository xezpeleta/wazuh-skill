# Wazuh 4.x rules and decoders (XML ruleset)

## Contents
1. How events flow (why decoders come first)
2. Where files live and what you may edit
3. Decoders: syntax, sibling decoders, JSON
4. Rules: syntax, options, chaining, correlation
5. Regex flavours (OS_Match, OS_Regex, PCRE2)
6. Changing stock rules/decoders safely
7. Worked examples
8. Common errors

---

## 1. How events flow

`log line` → **pre-decoding** (syslog header: timestamp, `hostname`, `program_name`) → **decoding**
(a parent decoder is selected by `program_name`/`prematch`, then its children extract fields such as
`srcip`, `user`, `action`) → **rule evaluation** (a tree: rules with no `if_sid`/`if_group` are roots;
children only run when the parent matched) → alert if the final matching rule's level ≥
`log_alert_level` (default 3).

So a new rule usually fails for one of two reasons: the decoder never extracted the field it
filters on, or it hangs off a parent rule (`if_sid`) that doesn't match. Run logtest
first to see what is actually decoded, then write the rule against that output.

**Pre-decoding decides which decoders are even tried** (verified on 4.14.10):
- If the pre-decoder extracts a `program_name`, only decoders with a `<program_name>` are tried.
  A prematch-only decoder is **never** tried on that event, however well its prematch matches.
- If there is no `program_name`, only the decoders without one are tried, in load order
  (`ruleset/decoders`, then `etc/decoders`, files alphabetically, then document order). The first
  parent whose prematch matches wins.
- Decoders match against what is left **after** the header is stripped, not the full line. A line
  can lose its timestamp and its first token even when logtest's `predecoder` shows only a
  `timestamp` (see §7: application logs that look like syslog). `predecoder` lists the extracted
  fields, not the remaining text. To see that text, use the marker probe (§7).

## 2. Files

| What | Path on manager | Notes |
|---|---|---|
| Custom rules | `/var/ossec/etc/rules/*.xml` (`local_rules.xml` by default) | API `relative_dirname=etc/rules` |
| Custom decoders | `/var/ossec/etc/decoders/*.xml` (`local_decoder.xml`) | API `relative_dirname=etc/decoders` |
| CDB lists | `/var/ossec/etc/lists/` | must also be declared in `ossec.conf` `<ruleset><list>` |
| Stock ruleset | `/var/ossec/ruleset/{rules,decoders}` | **never edit**: overwritten on upgrade |

Custom rule IDs: **100000–120000**. Pick a block per use case (e.g. 100100–100199 for one app)
and check it is free: `wazuh_api.py get /rules -p rule_ids=100100-100199`. A duplicate ID
is skipped with a warning (only the first rule loaded counts), so the new rule silently never fires.

A new file in `etc/rules` / `etc/decoders` is loaded automatically: the default `ossec.conf`
contains `<rule_dir>etc/rules</rule_dir>` and `<decoder_dir>etc/decoders</decoder_dir>`.

## 3. Decoders

```xml
<!-- parent: selects the log source -->
<decoder name="acme-vpn">
  <program_name>^acme-vpn$</program_name>
</decoder>

<!-- child: extracts fields -->
<decoder name="acme-vpn-auth">
  <parent>acme-vpn</parent>
  <prematch>^auth </prematch>
  <regex offset="after_prematch">^(\S+) user=(\S+) src=(\d+.\d+.\d+.\d+)</regex>
  <order>action, srcuser, srcip</order>
</decoder>
```

Elements:
- `program_name`: matched against the pre-decoded syslog program name (OS_Match). This is the
  cheapest way to pick a parent, and the only way when the event has a syslog header (§1).
- `prematch`: quick filter (OS_Regex by default). It is required on the parent when there is no
  `program_name`, e.g. for logs with no syslog header.
- `regex` + `order`: one capture group per field in `order`, in sequence. `offset` can be
  `after_parent`, `after_prematch` or `after_regex`. Using an offset makes the regex start after
  that point, which keeps it short and faster. **On a child, `offset="after_prematch"` needs the
  child's own `<prematch>`.** Without one, analysisd refuses to start (`(2120): Invalid offset
  value`), and the API rejects the upload with error 1113. Root decoders keyed on `program_name`
  are exempt (stock `imapd` does this).
- `type="pcre2"` on `prematch`/`regex` gives full PCRE2 (lookarounds, `{n}`, `[a-z]`).
- Field names in `order`: the static ones are `srcip, dstip, srcport, dstport, protocol, action,
  id, url, data, extra_data, status, system_name, srcuser, dstuser`. **Any other name** is a
  dynamic field (e.g. `acme.session_id`). Rules match dynamic fields with
  `<field name="acme.session_id">`.
- **The event's decoder name is the parent's.** `decoder.name` and `<decoded_as>` use the parent
  name even when a child extracted the fields, so `<decoded_as>acme-vpn-auth</decoded_as>` never
  matches. Key rules on the parent name and tell children apart by their fields. The exception
  is `<use_own_name>true</use_own_name>`: the event then carries the child's name, but **only if
  that child has its own `<prematch>`**. Without one, the element is silently ignored (verified
  on 4.14.10).

**How children are chosen** (verified on 4.14.10). Children with *different* names are
first-match-wins, not "try them all":
- A child **with** a `<prematch>` is skipped when its prematch fails, and the next child is tried.
  So when a source has several line shapes, give each child its own prematch.
- A child **without** a prematch is taken as soon as it's reached. If its regex then fails, the
  chain stops: later children never run. A `^(.*)$` debugging child placed last never fires.
- Only the first matching child extracts fields. To extract optional or moving fields from one
  line, use sibling decoders (below).

**Several parents with the same name** are alternative prematches for one decoder. The stock
ruleset does this, e.g. `cisco-ios`. But **a child attaches only to the same-name parents loaded
before it** (verified on 4.14.10). Files load alphabetically, so the same parent name in two
custom files (for example after copying a decoder into `local_decoder.xml` to test it) gives
each definition a different set of children. The symptom is "the parent matches, the children
don't". Keep one definition per parent name, or put all definitions before all children in one
file. `check_ruleset.py` warns about both cases, and `upload decoder` warns when a name you
upload already exists in another file on the manager.

**Sibling decoders.** Several decoders with the *same name* and the same parent, each with its own
`regex` and `order`. All of them are tried, so fields can be extracted from a log whose segments
move around or are optional:

```xml
<decoder name="acme-vpn-kv">
  <parent>acme-vpn</parent>
  <regex>user=(\S+)</regex>
  <order>srcuser</order>
</decoder>
<decoder name="acme-vpn-kv">
  <parent>acme-vpn</parent>
  <regex>src=(\S+)</regex>
  <order>srcip</order>
</decoder>
```

**JSON logs** need no custom decoder. The built-in `json` decoder parses any event that is a JSON
object (or has a syslog header followed by JSON), so `<field name="event.outcome">failure</field>`
works directly in rules. Nested keys use dots. To scope a rule to JSON events, add
`<decoded_as>json</decoded_as>`. For JSON after a custom prefix, write a parent decoder with
`<prematch>` and a child with `<plugin_decoder offset="after_parent">JSON_Decoder</plugin_decoder>`.

**Windows eventchannel** events are already decoded (`win.system.eventID`,
`win.eventdata.targetUserName`, ...). Rules use `<if_sid>60000-ish base rule</if_sid>` +
`<field name="win.system.eventID">^4625$</field>`. Find the base rule with
`get /rules -p search=... -p filename=0575-win-base_rules.xml`.

## 4. Rules

```xml
<group name="acme,vpn,">
  <rule id="100110" level="0">
    <decoded_as>acme-vpn</decoded_as>
    <description>Acme VPN messages grouped.</description>
  </rule>

  <rule id="100111" level="5">
    <if_sid>100110</if_sid>
    <action>login_failed</action>
    <description>Acme VPN: authentication failure for $(srcuser) from $(srcip).</description>
    <mitre><id>T1110</id></mitre>
    <group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,gdpr_IV_35.7.d,</group>
  </rule>

  <rule id="100112" level="10" frequency="8" timeframe="120" ignore="60">
    <if_matched_sid>100111</if_matched_sid>
    <same_srcip />
    <description>Acme VPN: brute force from $(srcip) (8 failures in 2 min).</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,pci_dss_11.4,</group>
  </rule>
</group>
```

Rule attributes: `id`, `level` (0–16, where 0 means never alert), `frequency` + `timeframe` (seconds),
`ignore` (seconds the rule stays silent after firing, **for every source, not just the one that fired**: a
second attacker in that window raises no alert. Keep it short; stock rules use 60), `maxsize`,
`noalert="1"`, `overwrite="yes"`.

Matching options (all of them must match):
- `match`: OS_Match on the full log. Fast; use it for literal substrings.
- `regex`: OS_Regex on the full log (`type="pcre2"` available).
- `decoded_as`: the decoder name.
- `srcip`, `dstip` (accept CIDR and `!` negation), `user`, `srcport`, `dstport`, `program_name`,
  `hostname`, `location`, `action`, `id`, `url`, `status`, `protocol`, `system_name`, `data`,
  `extra_data`.
  These tags check the **static** field of that name. `<action>Ban</action>` checks the decoder's
  `action` field, so it never matches when the decoder stored the value in a dynamic field such
  as `f2b.action`. In that case use `<field name="f2b.action">`.
- `field name="x" [type="pcre2"] [negate="yes"]`: any decoded/dynamic field.
- `list field="srcip" lookup="address_match_key">etc/lists/blocked-ips</list>`: CDB lookup.
  Lookups: `match_key`, `not_match_key`, `match_key_value` (+`check_value`), `address_match_key`,
  `not_address_match_key`, `address_match_key_value`.
- `time` (e.g. `6 pm - 8:30 am`), `weekday` (`weekends`, `monday - friday`).

Tree / correlation:
- `if_sid` (comma-separated IDs), `if_group`, `if_level`: make this a child rule. **Children are
  tried highest level first**, whatever their order in the file (verified on 4.14.10). When a
  level-10 and a level-4 child both match, the level-10 one wins, so overlapping conditions don't
  behave like an if/else chain written top to bottom.
- `if_matched_sid` / `if_matched_group` **with** `frequency`/`timeframe`: fire when the referenced
  rule matched N times within the window. Note: N is the `frequency` value, and the current event
  counts.

**Correlation can miss fast bursts, and logtest doesn't show it.** analysisd matches rules in several
threads by default (`analysisd.rule_matching_threads=0`, one per core), so failures that arrive together may
not count each other. Measured with a custom `frequency="6"` rule on 8 cores, sending six failures at once from
each of 16 IPs: 8 of 16 bursts raised the alert on 4.14.11. With one thread, 16 of 16 did. On 4.12.0, failures
1 s apart were usually counted. Stock frequency rules use the same mechanism, so they are probably affected
**[unverified]**.
- Test a frequency rule on the live pipeline with a real burst (a synthetic one, several times), not only in
  logtest.
- `analysisd.rule_matching_threads=1` in the manager's `/var/ossec/etc/local_internal_options.conf`, plus a
  restart, fixes it. It is the user's decision: it affects the whole manager and can lower its maximum
  throughput. Afterwards, watch for dropped events (`hardening-and-health.md` §6).
- Otherwise, a lower `frequency` helps, or an indexer monitor (`monitors-and-retention.md`), which counts the
  indexed alerts and doesn't depend on this.

**Correlation semantics** (all verified on 4.14.10 with logtest):
- `frequency` must be **2–9999**. analysisd rejects `frequency="1"`, and so does the upload.
- With `<if_sid>X</if_sid><if_matched_sid>Y</if_matched_sid>`, the current event is the X match and
  `frequency=N` needs **N−1 earlier Y matches**. So `frequency="2"` means "at least one earlier Y".
  That's the idiom for "success after failures" (recipe in §7).
- `if_matched_*` **without** `frequency` is not dead. It behaves like `frequency="2"`, firing on
  every matching event once one earlier match exists, which is usually far noisier than intended.
  `frequency` without `timeframe` also loads and uses a default window. Set both explicitly.
- **`timeframe` uses processing time, not the event's timestamp.** Three events stamped hours
  apart but sent together satisfy a 5 s window, and three events stamped in the same second but
  sent 4 s apart don't. In production, a backlog that arrives in a burst (an agent reconnecting)
  correlates as a burst. In logtest, test slow sequences with real delays:
  `logtest --events-file seq.txt --delay 20` (one session, 20 s between events).
- **An event counted by a correlation alert is spent for rules of the same or lower level.**
  With a level-10 "4 failures" rule and a "success after 4 failures" rule on the same `Y`: at
  level 11 or 12, the success rule still fires after the burst alert. At level 10 or 8, it doesn't,
  until enough new failures arrive. Two rules counting the same `Y` therefore interact. Give the
  one that must always see the events the higher level, or count different base rules, and test
  the exact combination in one logtest session.
- `same_srcip`, `same_user`, `same_field`, `different_field`, `same_location`, etc. scope the
  counting.
- `<options>`: `no_full_log`, `alert_by_email`, `no_email_alert`, `no_log`.
- `<description>` can interpolate fields: `$(srcip)`, `$(win.eventdata.targetUserName)`.
- `<group>` tags drive dashboards and compliance views. Keep the trailing comma convention and use
  the standard compliance tags (`pci_dss_`, `gdpr_`, `hipaa_`, `nist_800_53_`, `tsc_`).
- `<mitre><id>Txxxx</id></mitre>`: the ID must exist in Wazuh's MITRE DB, or analysisd logs a warning.

Level guide (Wazuh's rule classification): 0 ignored · 2 low-priority system notification ·
3 successful/authorized event · 4 low-priority system error · 5 user-generated error ·
6 low-relevance attack · 7 "bad word" match · 8 first time seen · 9 error from invalid source ·
10 multiple user-generated errors (brute force) · 11 integrity-checking warning ·
12 high-importance event · 13 unusual error · 14 high-importance security event · 15 severe attack.

## 5. Regex flavours

| | OS_Match (`match`, `program_name`) | OS_Regex (`regex`, `prematch` default) |
|---|---|---|
| Purpose | literal-ish substring | lightweight regex |
| Specials | `^` start, `$` end, `\|` OR, `!` negate | `\w \d \s \S \W \D \t \p` (punctuation) `\.` (**any char**), `+ *`, `^ $ \|`, `( )` capture |
| Missing | — | no `{n}`, no `[...]` classes, no `?` quantifier, no lookarounds |

Escapes inside OS_Regex: `\\ \( \) \$ \| \< \.`. A literal dot in an IP pattern is fine as
`\d+.\d+.\d+.\d+`, because an unescaped `.` is literal in OS_Regex. Anything harder:
`type="pcre2"`.

The following was verified on 4.14.10 in a `<prematch>`. It's backwards from other regex dialects:
plain `.` is a **literal** dot (`a.c` does not match `abc`), and `\.` matches **any** character.
`[` and `]` are literal. `\s+`, ` +`, literal runs of spaces and `|` alternation all work, and
the API accepts them. If a pattern "never matches", suspect the text it runs on (§1, §7) before
the syntax.
XML escaping still applies: write `&amp;`, `&lt;`, `&gt;` inside patterns.

## 6. Changing stock content safely

- **Tune a stock rule** (level, description, groups): copy the whole `<rule>` into a custom file,
  keep the same ID, add `overwrite="yes"`, and change only what's needed. The `if_sid` and match
  conditions must stay the same, or the tree breaks.
- **Silence a noisy rule for some cases**: write a child rule with `level="0"`
  (`<if_sid>5710</if_sid><srcip>10.0.0.0/8</srcip>`). This is better than overwriting.
  How correlation interacts with this: each event ends at exactly one rule, the deepest child that
  matched. `if_matched_sid` / `if_matched_group` counters only count events whose **final** rule was
  the referenced one. Once your level-0 child takes an event, it no longer counts towards 5710, so
  the frequency rules built on 5710 (5712, 5763 ...) stop firing for those sources on their own.
  Adding `if_sid` children for the frequency rules too is harmless but redundant. Say so instead of
  claiming they would still fire.
- **Modify a stock decoder**: copy the stock file to `etc/decoders/`, edit it there, and exclude the
  original in `ossec.conf`:
  `<ruleset><decoder_exclude>ruleset/decoders/0310-ssh_decoders.xml</decoder_exclude></ruleset>`.
  The same applies to rules with `<rule_exclude>`. Then validate the config before restarting.

## 7. Worked examples

**Custom app (no syslog header)**: `2026-12-01T10:22:01Z acme-api level=WARN event=login_failed user=bob ip=203.0.113.9`

Some timestamp formats are stripped before decoders run and some are not: in a test, this line
reached the decoders whole. Never anchor a prematch on the timestamp. Anchor it on a stable part
of the message, and when in doubt check with the marker probe (next example):

```xml
<decoder name="acme-api">
  <prematch>acme-api level=\w+ event=</prematch>
</decoder>
<decoder name="acme-api-fields">
  <parent>acme-api</parent>
  <regex>level=(\w+) event=(\w+) user=(\S+) ip=(\S+)</regex>
  <order>acme.level, action, dstuser, srcip</order>
</decoder>
```

**Marker probe: see the exact text decoders receive.** Use it whenever logtest shows no decoder or
an unexpected one, *before* rewriting a regex. Add a unique marker to a copy of a sample line and
let a throwaway decoder capture everything it sees:

```xml
<decoder name="zz-probe">
  <prematch>PROBEXYZ</prematch>
  <regex type="pcre2">^(.*)$</regex>
  <order>probe_text</order>
</decoder>
```

Run logtest on `<real line> PROBEXYZ`. `probe_text` is the post-header text, and `predecoder`
shows the extracted `timestamp`/`hostname`/`program_name`. If an event has a `program_name`, the
probe can't fire (§1). Then the answer is already known: key the decoder on `<program_name>`.
No real event carries the marker, so the probe is harmless if it reaches production. Remove it
afterwards anyway.

**Application logs that look like syslog** (fail2ban, many Python/Java apps):
`2026-12-11 23:31:43,041 fail2ban.actions        [813551]: NOTICE  [sshd] Ban 203.0.113.7`

Verified on 4.14.10: `YYYY-MM-DD HH:MM:SS,mmm` is a format the pre-decoder knows. It strips the
timestamp **and the next token** (`fail2ban.actions `), leaves no hostname or program_name, and
decoders see `       [813551]: NOTICE  [sshd] Ban ...`. A prematch on `fail2ban` can never match.
The same timestamp without `,mmm` is *not* stripped, and the stock `windows-date-format` decoder
claims the line. A hand-typed sample can therefore behave differently from the real log, so test
with real lines.

Don't build on that half-parsed header. Give the events a real one on the agent with
`out_format` (in the group's `agent.conf`, see `agent-config.md` §5):

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/fail2ban.log</location>
  <out_format>$(timestamp) $(hostname) fail2ban: $(log)</out_format>
</localfile>
```

`$(timestamp)` renders as `Dec 12 11:54:02`. The pre-decoder then sets `program_name=fail2ban`,
the decoder sees the whole original line, and no prematch-only decoder can claim these events
(§1). Then key the parent on `program_name` and give each child its own prematch:

```xml
<decoder name="fail2ban">
  <program_name>^fail2ban$</program_name>
</decoder>
<decoder name="fail2ban-fields">
  <parent>fail2ban</parent>
  <prematch type="pcre2">\]: \w+\s+\[[^\]]+\] (?:Ban|Unban|Restore Ban|Found) </prematch>
  <regex type="pcre2">\]: (\w+)\s+\[([^\]]+)\] (Ban|Unban|Restore Ban|Found) (\S+)</regex>
  <order>f2b.level, f2b.jail, f2b.action, srcip</order>
</decoder>
```

```xml
<group name="fail2ban,">
  <rule id="100840" level="0">
    <decoded_as>fail2ban</decoded_as>            <!-- the parent name, see §3 -->
    <description>fail2ban messages grouped.</description>
  </rule>
  <rule id="100841" level="5">
    <if_sid>100840</if_sid>
    <field name="f2b.action">^Ban$|^Restore Ban$</field>   <!-- dynamic field: not <action> -->
    <description>fail2ban: $(srcip) banned in jail $(f2b.jail).</description>
  </rule>
</group>
```

This was verified end to end on 4.14.10 (logcollector → analysisd → alerts). Ban and Restore Ban
lines alert at level 5. Unban and Found decode correctly and stay at level 0. A decoy prematch-only
decoder matching `login] ` did not claim the `[apache-wp-login] Found` lines.

**Success after failed logins** (verified on 4.14.10 with real sshd lines). Stock rule 40112
already alerts on a success that follows a brute-force *alert* (`authentication_failures` group,
e.g. 5763 at 8 failures). For a lower threshold, count the base failure rule directly:

```xml
<rule id="100150" level="12" frequency="5" timeframe="300">
  <if_sid>5715</if_sid>                  <!-- the current event: sshd authentication success -->
  <if_matched_sid>5760</if_matched_sid>  <!-- earlier events: sshd authentication failed -->
  <same_srcip />
  <description>sshd: login from $(srcip) succeeded after 4+ failed passwords.</description>
  <mitre><id>T1110</id></mitre>
</rule>
```

`frequency="5"` means 4 earlier failures plus this success: 3 failures and a success don't fire,
and neither do 4 failures from another IP. Keep the level at or above the rules that also count
5760 (5763 is level 10), or their alerts spend the failures first (§4). When the stock brute-force
rule has fired too (9 failures), 40112 wins the event over a level-12 rule. At level 13 your rule
wins (both verified).

**Diagnostic rule ladder: find which condition kills a rule.** Change one thing per experiment.
A test that changes two conditions at once proves nothing about either. Copy the failing rule
into several siblings under the same parent, each dropping **one** condition, with distinct
levels:

```xml
<rule id="119901" level="15"><if_sid>100840</if_sid><field name="f2b.action">^Ban$</field><field name="f2b.jail">sshd</field><description>ladder: full rule</description></rule>
<rule id="119902" level="14"><if_sid>100840</if_sid><field name="f2b.jail">sshd</field><description>ladder: without f2b.action</description></rule>
<rule id="119903" level="13"><if_sid>100840</if_sid><field name="f2b.action">^Ban$</field><description>ladder: without f2b.jail</description></rule>
```

Siblings are tried highest level first (§4), so logtest shows the highest rung that matches. If
the full rule (15) loses to 14, the condition missing from 14 (`f2b.action`) is the culprit. On
the fail2ban case, a ladder like this singled out an `<action>Ban</action>` condition at once,
because the decoder had stored the value in `f2b.action` instead.
Use a throwaway ID range, test only in logtest, and delete the ladder afterwards. Write down
only what an experiment actually separated, and label everything else as a hypothesis.

**Exclude a known scanner from SSH brute-force alerts**:

```xml
<rule id="100201" level="0">
  <if_sid>5710,5760</if_sid>             <!-- failed logins: unknown user, existing user -->
  <srcip>198.51.100.25</srcip>
  <description>Ignore internal vulnerability scanner SSH noise.</description>
</rule>
```

5712 and 5763 need no entry: they count 5710 and 5760, which this source no longer produces (§6).

**Windows: alert on a new member added to Domain Admins** (event 4728/4732/4756):

```xml
<rule id="100301" level="12">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^4728$|^4732$|^4756$</field>
  <field name="win.eventdata.targetUserName">^Domain Admins$</field>
  <description>User $(win.eventdata.memberName) added to Domain Admins by $(win.eventdata.subjectUserName).</description>
  <mitre><id>T1098</id></mitre>
  <group>group_changed,win_group_changed,pci_dss_10.2.5,</group>
</rule>
```

## 8. Common errors (from `ossec.log` / `GET /manager/logs -p level=error`)

- `Invalid decoder name: 'x'` has two causes:
  1. A **rule** has `<decoded_as>x</decoded_as>` and no decoder `x` is loaded. This is the
     confusing one: uploading a *decoder* file that removes or renames `x` fails with
     `1113 XML syntax error: Invalid decoder name: 'x'` even though the file you sent doesn't
     mention `x`. The API test-loads the whole ruleset and keeps the old file. To rename or move
     a decoder, work in this order: (1) upload decoders with the new name, keeping the old one,
     (2) upload the rules using the new name, (3) upload the decoders without the old name.
     `upload decoder` warns when this would happen.
  2. `Parent decoder name invalid`: the parent is defined *after* the child, or doesn't exist.
     Within a file, parents must come first.
- API error **1113** ("XML syntax error: ...") wraps analysisd's own load error. Read the
  message after the colon. For example, `(2120): Invalid offset value: 'after_prematch'` means a
  child decoder uses `offset="after_prematch"` without its own `<prematch>`.
- **Logtest shows old behaviour after an upload**: a *new* logtest session reads the ruleset from
  disk, so no restart is needed for logtest (verified on 4.14.10). A *reused* session (a `token`,
  or `--keep-session`) keeps the ruleset it started with. The live pipeline only picks up changes
  after a restart or reload. Allow time after a restart before you judge real events (a delay
  of about 30 s has been observed in production).
- **"rule: None" in archives**: an event whose final rule is level 0 is archived without
  `rule` (verified on 4.14.10). That's expected and doesn't mean the rule failed. Check level-0
  rules with logtest, and alerting rules in `wazuh-alerts-*`.
- `Duplicate rule ID` / `rule ID conflict`: pick another ID, or add `overwrite="yes"`.
- `Signature ID 'N' was not found ... Invalid 'if_sid'`: the parent rule doesn't exist (it may
  live in a file that loads later, or the ID is a typo).
- `XMLERR: ... Element not closed` / `Attribute not closed`: run `check_ruleset.py`. It is usually
  an unescaped `&` or `<`.
- Rule matches in logtest but no alert in the dashboard: the level is below `log_alert_level`,
  the manager wasn't restarted/reloaded, or the agent sends the log with a different
  `location`/format than the one tested.
- **A custom root rule cannot take over an event a stock root rule already matched.** analysisd
  tries root rules (no `if_sid`/`if_group`/`if_matched_*`) in load order, takes the first that
  matches, then descends into its children. Stock rules load first, so if e.g. 2501 matches the line,
  your root rule (even `decoded_as json` with a matching `pcre2`) never fires. To change the
  outcome, hang a child on the stock rule (`<if_sid>2501</if_sid>` plus a narrow condition) or
  redefine it with `overwrite="yes"`. Confirm with logtest using the real line, `--location` and
  `--log-format`, and check which rule ID wins.
- **`<field name="...">` takes the decoded field path without the `data.` prefix.** For
  `data.gworkspace.application` write `<field name="gworkspace.application">`. The `data.` prefix
  only exists in the indexer. It works only for dynamic fields; static ones (`srcuser`, `dstuser`,
  `srcip`, ...) are rejected ("Field is static") and have their own options: `<user>` (matches the
  decoded user), `<srcip>`, `<dstip>`, `<srcport>`, `<dstport>`, `<url>`, `<action>`, `<status>`,
  `<id>`, `<protocol>`, `<system_name>`, `<extra_data>`. There is no `<dstuser>` option. If none
  fits, match the text with `<regex>`/`<match>` on the full log.
- **JSON producers differ in spacing**: some emit `"user": "x"`, others (such as docker json-file
  envelopes) `"user":"x"`. Regexes over JSON text should use `"user":\s*"`.
- **An `if_sid` child that never matches**: look in `ossec.log` or the logtest messages for
  `Signature ID 'X' was not found`. The parent must already be loaded. Rule directories load in
  the `<rule_dir>` order of `ossec.conf` (stock `ruleset/rules` before `etc/rules`), files
  alphabetically within each.
