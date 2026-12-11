---
tags: [skill-creator]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

We're trialling Wazuh 5.0 (rc3) in the lab. Can you port this 4.x content to the 5.x format and tell me what doesn't carry over?

<decoder name="acme-vpn">
  <program_name>^acme-vpn$</program_name>
</decoder>
<decoder name="acme-vpn-auth">
  <parent>acme-vpn</parent>
  <regex>^auth (\w+) user=(\S+) src=(\S+)</regex>
  <order>action, srcuser, srcip</order>
</decoder>

<group name="acme,vpn,">
  <rule id="100110" level="0">
    <decoded_as>acme-vpn</decoded_as>
    <description>Acme VPN messages</description>
  </rule>
  <rule id="100111" level="5">
    <if_sid>100110</if_sid>
    <action>failed</action>
    <description>Acme VPN auth failure for $(srcuser) from $(srcip)</description>
    <mitre><id>T1110</id></mitre>
    <group>authentication_failed,pci_dss_10.2.4,</group>
  </rule>
  <rule id="100112" level="10" frequency="8" timeframe="120">
    <if_matched_sid>100111</if_matched_sid>
    <same_srcip />
    <description>Acme VPN brute force from $(srcip)</description>
  </rule>
</group>

Save the converted files.
