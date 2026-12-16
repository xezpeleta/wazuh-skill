#!/usr/bin/env python3
"""check_ruleset.py - offline sanity checks for Wazuh 4.x rule / decoder XML files.

Catches the mistakes that otherwise only show up as a manager that refuses to
start (or silently never fires the rule):

  * XML not well-formed (Wazuh files have several top-level elements, so the
    file is wrapped in a synthetic root before parsing)
  * rules: missing/duplicate/non-numeric ids, ids outside the custom range
    100000-120000 (unless overwrite="yes"), level outside 0-16, no description,
    frequency outside 2-9999, frequency without if_matched_*, frequency without
    timeframe or if_matched_* without frequency (both load, but rarely what was
    meant), unknown child tags
  * decoders: missing name, <regex> without <order> (or the reverse), number of
    capture groups different from number of <order> fields, offset="after_prematch"
    on a child without <prematch> (fatal for analysisd), use_own_name that is
    ignored, a child loaded before a same-name parent it won't attach to, a
    child without <prematch> followed by other children (they never run),
    children whose parent isn't defined in the files (external dependency)
  * rules vs decoders (pass decoder and rule files together): <decoded_as> naming
    a child decoder (events carry the parent's name), static tags such as
    <action> when the decoder never sets that field, <field name> for fields the
    decoder doesn't extract, <field> on static fields or with a "data." prefix

It cannot know the stock ruleset, so references to rule ids / decoders that are
not in the given files are listed as "external references" - confirm those with
the API (`wazuh_api.py get /rules -p rule_ids=...` or `get /decoders -p decoder_names=...`).

Usage: check_ruleset.py FILE [FILE ...]      exit 1 if any error, 0 otherwise
       Last line is always `RESULT: PASS|FAIL - N error(s), M warning(s)`.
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


STATIC_RULE_TAGS = {  # rule tag -> decoder <order> fields that feed it
    "srcip": {"srcip"}, "dstip": {"dstip"}, "srcport": {"srcport"}, "dstport": {"dstport"},
    "protocol": {"protocol"}, "action": {"action"}, "id": {"id"}, "url": {"url"},
    "data": {"data"}, "extra_data": {"extra_data"}, "status": {"status"},
    "system_name": {"system_name"}, "user": {"srcuser", "dstuser", "user"},
}
STATIC_FIELDS = {"srcip", "dstip", "srcport", "dstport", "protocol", "action", "id", "url", "data",
                 "extra_data", "status", "system_name", "srcuser", "dstuser", "user"}


def split_list(text):
    return [x for x in re.split(r"[,\s]+", (text or "").strip()) if x]


def check(paths, externals=None):
    """Lint the files together. Returns (errors, warnings, infos, per_file_counts).
    If `externals` is a dict, it is filled with the names referenced but not defined in these files:
    {"rules": [...], "decoders": [...] (decoded_as), "parents": [...]}."""
    errors, warnings, infos = [], [], []
    rule_ids, rule_refs = {}, {}    # rule_refs: referenced id -> ids of the rules referencing it
    rules = []          # (where, rule element)
    decs = []           # (path, where, decoder element), document order across files
    counts = {}

    for path in paths:
        root, err = load(path)
        if err:
            errors.append(f"{path}: {err}")
            counts[path] = None
            continue
        file_rules, file_decs = list(root.iter("rule")), list(root.iter("decoder"))
        counts[path] = (len(file_rules), len(file_decs))
        if not file_rules and not file_decs:
            warnings.append(f"{path}: contains no <rule> or <decoder> elements")

        for rule in file_rules:
            where = f"{path}: rule {rule.get('id', '?')}"
            rid = rule.get("id")
            if not rid or not rid.isdigit():
                errors.append(f"{where}: missing or non-numeric id")
                continue
            if rid in rule_ids:
                errors.append(f"{where}: duplicate id (also in {rule_ids[rid]})")
            rule_ids[rid] = path
            rules.append((where, rule))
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
                    warnings.append(f"{where}: frequency without timeframe uses the default window; "
                                    "set timeframe explicitly")
                if not tags & MATCHED_TAGS:
                    errors.append(f"{where}: frequency rules need <if_matched_sid> or <if_matched_group>")
                if rule.get("frequency").isdigit() and not 2 <= int(rule.get("frequency")) <= 9999:
                    errors.append(f"{where}: frequency must be 2-9999 (analysisd rejects "
                                  f"{rule.get('frequency')}). frequency=\"2\" already means one earlier match "
                                  "plus the current event")
            if tags & MATCHED_TAGS and not rule.get("frequency"):
                warnings.append(f"{where}: <if_matched_*> without frequency behaves like frequency=\"2\": it "
                                "fires on every matching event once one earlier match exists (verified on "
                                "4.14.10; stock 40112 relies on this). Fine if intended, otherwise set frequency")
            for tag in ("if_sid", "if_matched_sid"):
                for el in rule.findall(tag):
                    for ref in split_list(el.text):
                        rule_refs.setdefault(ref, []).append(rid)
            for el in rule.findall("field"):
                fname = el.get("name")
                if not fname:
                    errors.append(f"{where}: <field> without name attribute")
                elif fname.startswith("data."):
                    errors.append(f"{where}: <field name=\"{fname}\">: drop the 'data.' prefix "
                                  "(it only exists in the indexer)")
                elif fname in STATIC_FIELDS:
                    errors.append(f"{where}: <field name=\"{fname}\"> on a static field is rejected; "
                                  f"use its own tag (e.g. <{fname}>)")

        for dec in file_decs:
            name = dec.get("name")
            where = f"{path}: decoder {name or '?'}"
            if not name:
                errors.append(f"{where}: missing name attribute")
                continue
            decs.append((path, where, dec))
            for t in {c.tag for c in dec} - DECODER_TAGS:
                warnings.append(f"{where}: unknown element <{t}>")
            regexes, orders = dec.findall("regex"), dec.findall("order")
            if regexes and not orders and not dec.findtext("plugin_decoder"):
                warnings.append(f"{where}: <regex> without <order> - captured values are discarded")
            if orders and not regexes:
                errors.append(f"{where}: <order> without <regex>")
            if len(regexes) == 1 and len(orders) == 1:
                rx = regexes[0]
                rtype = rx.get("type", "osregex")
                ngroups = count_groups(rx.text or "", rtype)
                nfields = len(split_list(orders[0].text))
                if ngroups != nfields:
                    errors.append(f"{where}: regex has {ngroups} capture group(s) but <order> lists "
                                  f"{nfields} field(s)")
            has_prematch = dec.find("prematch") is not None
            is_child = bool((dec.findtext("parent") or "").strip())
            for el in list(dec.findall("regex")) + list(dec.findall("plugin_decoder")):
                if el.get("offset") == "after_prematch" and is_child and not has_prematch:
                    errors.append(f"{where}: offset=\"after_prematch\" on a child without its own <prematch> "
                                  "- analysisd refuses to start ((2120) Invalid offset value)")
            if is_child and (dec.findtext("use_own_name") or "").strip() == "true" and not has_prematch:
                warnings.append(f"{where}: <use_own_name> is ignored on a child without its own <prematch>; "
                                "events keep the parent's name")

    # ---- decoder structure -------------------------------------------------------------------
    parent_defs, child_defs, children_of = {}, {}, {}
    for pos, (path, where, dec) in enumerate(decs):
        name, parent = dec.get("name"), (dec.findtext("parent") or "").strip()
        if parent:
            child_defs.setdefault(name, []).append((path, parent))
            children_of.setdefault(parent, []).append((where, dec))
            # a child attaches only to the same-name parents loaded BEFORE it (verified on 4.14.10)
            later = [p for q, (p, _, d) in enumerate(decs) if q > pos and d.get("name") == parent
                     and not (d.findtext("parent") or "").strip()]
            if later:
                warnings.append(f"{where}: parent '{parent}' is defined again after this child (in "
                                f"{', '.join(sorted(set(later)))}); that later definition does not get this "
                                "child. Children attach only to same-name parents loaded before them "
                                "(files load alphabetically). Prefer a single parent definition")
        else:
            parent_defs.setdefault(name, []).append(path)
    for name, files in parent_defs.items():
        if len(set(files)) > 1:
            warnings.append(f"parent decoder '{name}' is defined in several files ({', '.join(sorted(set(files)))}). "
                            "Each definition is an alternative prematch, and which children it gets "
                            "depends on file load order. Keep it in one file unless that is intended")
    for name, defs in child_defs.items():
        if len({p for _, p in defs}) > 1:
            warnings.append(f"child decoder name '{name}' is used under different parents: "
                            f"{', '.join(sorted({p for _, p in defs}))}")
    for parent, kids in children_of.items():
        # consecutive same-name children are siblings (all tried); different names are first-match-wins
        units = []
        for where, dec in kids:
            if units and units[-1][0] == dec.get("name"):
                units[-1][1].append((where, dec))
            else:
                units.append((dec.get("name"), [(where, dec)]))
        for i, (uname, members) in enumerate(units[:-1]):
            # the first sibling's prematch gates the whole group (stock pattern: auditd, windows)
            if members[0][1].find("prematch") is None:
                later = ", ".join(n for n, _ in units[i + 1:])
                warnings.append(f"{members[0][0]}: child of '{parent}' has no <prematch>, so it is taken "
                                f"whenever reached and later children ({later}) never run. "
                                "Give each child its own <prematch>")
    external_parents = sorted({p for p in children_of if p not in parent_defs and p not in child_defs})

    # ---- rule <-> decoder cross-checks ---------------------------------------------------------
    def decoder_fields(name, seen=None):
        """Fields a decoder name can produce, or None if unknown (not in these files / plugin)."""
        seen = seen or set()
        if name in seen:
            return set()
        seen.add(name)
        own = [d for _, _, d in decs if d.get("name") == name]
        if not own:
            return None
        fields = set()
        for d in own + [d for _, d in children_of.get(name, [])]:
            if d.findtext("plugin_decoder"):
                return None
            for o in d.findall("order"):
                fields.update(split_list(o.text))
        return fields

    by_id = {r.get("id"): r for _, r in rules}

    def rule_decoder(rule, seen=None):
        seen = seen or set()
        da = (rule.findtext("decoded_as") or "").strip()
        if da:
            return da
        for ref in split_list(rule.findtext("if_sid")):
            if ref in by_id and ref not in seen:
                seen.add(ref)
                d = rule_decoder(by_id[ref], seen)
                if d:
                    return d
        return None

    external_decoders = set()
    for where, rule in rules:
        da = (rule.findtext("decoded_as") or "").strip()
        if da:
            own_named = [d for _, _, d in decs if d.get("name") == da
                         and (d.findtext("use_own_name") or "").strip() == "true"
                         and d.find("prematch") is not None]
            if da in parent_defs or own_named:
                pass
            elif da in child_defs:
                parents = ", ".join(sorted({p for _, p in child_defs[da]}))
                errors.append(f"{where}: <decoded_as>{da}</decoded_as> names a child decoder; events "
                              f"carry the parent's name ({parents}), so this rule never matches. Use the parent name, "
                              "or give the child <use_own_name>true</use_own_name> and its own <prematch>")
            else:
                external_decoders.add(da)
        dec = rule_decoder(rule)
        fields = decoder_fields(dec) if dec else None
        if fields is None:
            continue
        for tag, feeds in STATIC_RULE_TAGS.items():
            if rule.find(tag) is not None and not fields & feeds:
                dyn = sorted(f for f in fields if f.split(".")[-1] == tag or f.endswith("_" + tag))
                hint = f" Did you mean <field name=\"{dyn[0]}\">?" if dyn else ""
                warnings.append(f"{where}: <{tag}> checks the static '{tag}' field, but decoder '{dec}' "
                                f"never sets it, so the rule can't match.{hint}")
        for el in rule.findall("field"):
            fname = el.get("name") or ""
            if fname and fname not in STATIC_FIELDS and not fname.startswith("data.") and \
                    not any(f == fname or f.startswith(fname + ".") for f in fields):
                warnings.append(f"{where}: <field name=\"{fname}\">: decoder '{dec}' extracts no such "
                                f"field (it extracts: {', '.join(sorted(fields)) or 'none'})")

    if external_parents:
        infos.append(f"external parent decoders (verify they exist): {', '.join(external_parents)}")
    if external_decoders:
        infos.append(f"external <decoded_as> decoders (verify they exist on the manager, or pass the "
                     f"decoder file too): {', '.join(sorted(external_decoders))}")
    external_rules = sorted(r for r in rule_refs if r not in rule_ids)
    if externals is not None:
        externals.update(rules=external_rules, decoders=sorted(external_decoders), parents=external_parents,
                         rule_users={r: rule_refs[r] for r in external_rules})
    if external_rules:
        infos.append(f"external rule references (verify they exist on the manager): {', '.join(external_rules)}")
    return errors, warnings, infos, counts


def main(paths):
    errors, warnings, infos, counts = check(paths)
    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARN    {w}")
    for i in infos:
        print(f"INFO    {i}")
    print()
    for path, c in counts.items():
        print(f"  {path}: " + ("not parsed" if c is None else f"{c[0]} rule(s), {c[1]} decoder(s)"))
    verdict = "FAIL" if errors else "PASS"
    print(f"RESULT: {verdict} - {len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0 if len(sys.argv) > 1 else 1)
    sys.exit(main(sys.argv[1:]))
