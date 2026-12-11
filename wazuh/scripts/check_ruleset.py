#!/usr/bin/env python3
"""check_ruleset.py - offline sanity checks for Wazuh 4.x rule / decoder XML files.

Catches the mistakes that otherwise only show up as a manager that refuses to
start (or silently never fires the rule):

  * XML not well-formed (Wazuh files have several top-level elements, so the
    file is wrapped in a synthetic root before parsing)
  * rules: missing/duplicate/non-numeric ids, ids outside the custom range
    100000-120000 (unless overwrite="yes"), level outside 0-16, no description,
    frequency without timeframe or without if_matched_*, unknown child tags
  * decoders: missing name, <regex> without <order> (or the reverse), number of
    capture groups different from number of <order> fields, children whose
    parent isn't defined in the file (reported as external dependency)

It cannot know the stock ruleset, so references to rule ids / decoders that are
not in the given files are listed as "external references" - confirm those with
the API (`wazuh_api.py get /rules -p rule_ids=...` or `get /decoders -p decoder_names=...`).

Usage: check_ruleset.py FILE [FILE ...]      exit 1 if any error, 0 otherwise
"""
import re
import sys
import xml.etree.ElementTree as ET

RULE_TAGS = {
    "match", "regex", "decoded_as", "category", "field", "srcip", "dstip", "srcport", "dstport",
    "data", "extra_data", "user", "system_name", "program_name", "protocol", "hostname", "time",
    "weekday", "id", "url", "location", "action", "status", "srcgeoip", "dstgeoip", "if_sid",
    "if_group", "if_level", "if_matched_sid", "if_matched_group", "same_id", "different_id",
    "same_srcip", "different_srcip", "same_dstip", "different_dstip", "same_srcport",
    "different_srcport", "same_dstport", "different_dstport", "same_location", "different_location",
    "same_srcuser", "different_srcuser", "same_user", "different_user", "same_protocol",
    "different_protocol", "same_action", "different_action", "same_data", "different_data",
    "same_extra_data", "different_extra_data", "same_status", "different_status",
    "same_system_name", "different_system_name", "same_url", "different_url",
    "same_srcgeoip", "different_srcgeoip", "same_dstgeoip", "different_dstgeoip",
    "same_field", "different_field", "global_frequency", "same_source_ip", "same_dst_ip",
    "description", "list", "info", "options", "check_diff", "group", "mitre", "var",
    "not_same_source_ip", "not_same_id", "not_same_user", "not_same_agent", "same_agent",
    "different_agent", "scrip", "regex_type",
}
DECODER_TAGS = {
    "parent", "prematch", "regex", "order", "fts", "ftscomment", "program_name", "type",
    "plugin_decoder", "use_own_name", "json_null_field", "json_array_structure", "accumulate",
    "var",
}
MATCHED_TAGS = {"if_matched_sid", "if_matched_group"}


def count_groups(regex, rtype):
    """Count capture groups. OS_Regex: every unescaped '('. PCRE2: skip (?:...) etc."""
    n, i = 0, 0
    while i < len(regex):
        c = regex[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            if rtype == "pcre2" and regex[i + 1:i + 2] == "?":
                named = regex[i + 2:i + 3] in ("<", "P", "'") and regex[i + 2:i + 4] not in ("<=", "<!")
                n += 1 if named else 0
            else:
                n += 1
        i += 1
    return n


def load(path):
    text = open(path, encoding="utf-8").read()
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        return ET.fromstring(f"<__root__>{text}</__root__>"), None
    except ET.ParseError as e:
        line, col = e.position
        return None, f"XML not well-formed at line {line}, col {col}: {e}. " \
                     "Remember to escape & as &amp; and < as &lt; inside <regex>/<match>."


def main(paths):
    errors, warnings = [], []
    rule_ids, rule_refs = {}, set()
    decoders, parents_needed = set(), set()

    for path in paths:
        root, err = load(path)
        if err:
            errors.append(f"{path}: {err}")
            continue

        for rule in root.iter("rule"):
            where = f"{path}: rule {rule.get('id', '?')}"
            rid = rule.get("id")
            if not rid or not rid.isdigit():
                errors.append(f"{where}: missing or non-numeric id")
                continue
            if rid in rule_ids:
                errors.append(f"{where}: duplicate id (also in {rule_ids[rid]})")
            rule_ids[rid] = path
            overwrite = rule.get("overwrite", "no") == "yes"
            if not overwrite and not (100000 <= int(rid) <= 120000):
                warnings.append(f"{where}: id outside custom range 100000-120000 "
                                "(collides with stock rules unless overwrite=\"yes\" is intended)")
            lvl = rule.get("level")
            if lvl is None or not lvl.isdigit() or not 0 <= int(lvl) <= 16:
                errors.append(f"{where}: level must be an integer 0-16 (got {lvl!r})")
            if rule.find("description") is None or not (rule.findtext("description") or "").strip():
                errors.append(f"{where}: missing <description>")
            tags = {c.tag for c in rule}
            for t in tags - RULE_TAGS:
                warnings.append(f"{where}: unknown element <{t}>")
            if rule.get("frequency"):
                if not rule.get("timeframe"):
                    errors.append(f"{where}: frequency set without timeframe")
                if not tags & MATCHED_TAGS:
                    errors.append(f"{where}: frequency rules need <if_matched_sid> or <if_matched_group>")
                elif int(rule.get("frequency")) < 2:
                    warnings.append(f"{where}: frequency < 2 makes little sense")
            if tags & MATCHED_TAGS and not rule.get("frequency"):
                errors.append(f"{where}: <if_matched_*> requires frequency/timeframe attributes")
            for tag in ("if_sid", "if_matched_sid"):
                for el in rule.findall(tag):
                    for ref in re.split(r"[,\s]+", (el.text or "").strip()):
                        if ref:
                            rule_refs.add(ref)
            for el in rule.findall("field"):
                if not el.get("name"):
                    errors.append(f"{where}: <field> without name attribute")

        for dec in root.iter("decoder"):
            name = dec.get("name")
            where = f"{path}: decoder {name or '?'}"
            if not name:
                errors.append(f"{where}: missing name attribute")
                continue
            decoders.add(name)
            for t in {c.tag for c in dec} - DECODER_TAGS:
                warnings.append(f"{where}: unknown element <{t}>")
            parent = dec.findtext("parent")
            if parent:
                parents_needed.add((parent.strip(), where))
            regexes, orders = dec.findall("regex"), dec.findall("order")
            if regexes and not orders and not dec.findtext("plugin_decoder"):
                warnings.append(f"{where}: <regex> without <order> - captured values are discarded")
            if orders and not regexes:
                errors.append(f"{where}: <order> without <regex>")
            if len(regexes) == 1 and len(orders) == 1:
                rx = regexes[0]
                rtype = rx.get("type", "osregex")
                ngroups = count_groups(rx.text or "", rtype)
                nfields = len([f for f in re.split(r"[,\s]+", orders[0].text or "") if f])
                if ngroups != nfields:
                    errors.append(f"{where}: regex has {ngroups} capture group(s) but <order> lists "
                                  f"{nfields} field(s)")

    external_rules = sorted(r for r in rule_refs if r not in rule_ids)
    external_parents = sorted({p for p, _ in parents_needed if p not in decoders})

    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARN    {w}")
    if external_rules:
        print(f"INFO    external rule references (verify they exist on the manager): {', '.join(external_rules)}")
    if external_parents:
        print(f"INFO    external parent decoders (verify they exist): {', '.join(external_parents)}")
    print(f"\n{len(rule_ids)} rule(s), {len(decoders)} decoder name(s), "
          f"{len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1:]))
