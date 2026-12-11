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

## 2. Files

| What | Path on manager | Notes |
|---|---|---|
| Custom rules | `/var/ossec/etc/rules/*.xml` (`local_rules.xml` by default) | API `relative_dirname=etc/rules` |
| Custom decoders | `/var/ossec/etc/decoders/*.xml` (`local_decoder.xml`) | API `relative_dirname=etc/decoders` |
| CDB lists | `/var/ossec/etc/lists/` | must also be declared in `ossec.conf` `<ruleset><list>` |
| Stock ruleset | `/var/ossec/ruleset/{rules,decoders}` | **never edit**: overwritten on upgrade |

Custom rule IDs: **100000–120000**. Pick a block per use case (e.g. 100100–100199 for one app)
and check it is free: `wazuh_api.py get /rules -p rule_ids=100100-100199`. A duplicate ID
stops analysisd from starting.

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
  cheapest way to pick a parent.
- `prematch`: quick filter (OS_Regex by default). It is required on the parent when there is no
  `program_name`, e.g. for logs with no syslog header.
- `regex` + `order`: one capture group per field in `order`, in sequence. `offset` can be
  `after_parent`, `after_prematch` or `after_regex`. Using an offset makes the regex start after
  that point, which keeps it short and faster.
- `type="pcre2"` on `prematch`/`regex` gives full PCRE2 (lookarounds, `{n}`, `[a-z]`).
- Field names in `order`: the static ones are `srcip, dstip, srcport, dstport, protocol, action,
  id, url, data, extra_data, status, system_name, srcuser, dstuser`. **Any other name** is a
  dynamic field (e.g. `acme.session_id`). Rules match dynamic fields with
  `<field name="acme.session_id">`.
- `use_own_name="true"` on a child shows the child name in the alert instead of the parent's.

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

  <rule id="100112" level="10" frequency="8" timeframe="120" ignore="300">
    <if_matched_sid>100111</if_matched_sid>
    <same_srcip />
    <description>Acme VPN: brute force from $(srcip) (8 failures in 2 min).</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,pci_dss_11.4,</group>
  </rule>
</group>
```

Rule attributes: `id`, `level` (0–16, where 0 means never alert), `frequency` + `timeframe` (seconds),
`ignore` (seconds to suppress after firing; keeps brute-force alerts from flooding), `maxsize`,
`noalert="1"`, `overwrite="yes"`.

Matching options (all of them must match):
- `match`: OS_Match on the full log. Fast; use it for literal substrings.
- `regex`: OS_Regex on the full log (`type="pcre2"` available).
- `decoded_as`: the decoder name.
- `srcip`, `dstip` (accept CIDR and `!` negation), `user`, `srcport`, `dstport`, `program_name`,
  `hostname`, `location`, `action`, `id`, `url`, `status`, `protocol`, `system_name`, `data`,
  `extra_data`.
- `field name="x" [type="pcre2"] [negate="yes"]`: any decoded/dynamic field.
- `list field="srcip" lookup="address_match_key">etc/lists/blocked-ips</list>`: CDB lookup.
  Lookups: `match_key`, `not_match_key`, `match_key_value` (+`check_value`), `address_match_key`,
  `not_address_match_key`, `address_match_key_value`.
- `time` (e.g. `6 pm - 8:30 am`), `weekday` (`weekends`, `monday - friday`).

Tree / correlation:
- `if_sid` (comma-separated IDs), `if_group`, `if_level`: make this a child rule.
- `if_matched_sid` / `if_matched_group` **with** `frequency`/`timeframe`: fire when the referenced
  rule matched N times within the window. Note: N is the `frequency` value, and the current event
  counts.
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

The pre-decoder recognises several timestamp formats (syslog, ISO 8601, ...) and strips them
before decoders run. A `prematch` anchored on the timestamp can therefore silently fail. Anchor
the parent on the stable part of the line instead, and check logtest **Phase 1** (`predecoder` in
`wazuh_api.py logtest` output) to see what is left of the line:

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

**Exclude a known scanner from SSH brute-force alerts**:

```xml
<rule id="100201" level="0">
  <if_sid>5710,5712,5763</if_sid>
  <srcip>198.51.100.25</srcip>
  <description>Ignore internal vulnerability scanner SSH noise.</description>
</rule>
```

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

- `Invalid decoder name: 'x'` or `Parent decoder name invalid`: the parent is defined *after* the
  child, or doesn't exist. Within a file, parents must come first.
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
