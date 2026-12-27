# Nine Months of Quiet: PCAP Forensics of a SUNBURST-Style Intrusion

> A full network-forensics investigation of one packet capture: how a quiet backdoor checked in 584 times, got orders only 4 times, and turned a single workstation into a remote-controlled host.

Completed as part of the **NULLTACK Purple Team Bootcamp** (Week 15 Golden task).
Author: **Husain Mushtaq**, Cybersecurity student, University of Babylon.

---

## Overview

The 2020 SolarWinds compromise showed that the most dangerous attacks are often the quietest: according to SolarWinds' own investigation, the malicious code was injected starting **February 20, 2020**, and stayed unnoticed for months.

This case applies that lesson to a single PCAP. The goal was to answer, from network evidence alone:

- How did the infection start?
- Which host and user were affected?
- What did the attacker send, and when?
- Was data stolen?
- Which controls would have caught it early?

Every finding is labelled as **Proven** (seen in the traffic), **Assessment** (strong inference), or **Limit** (cannot be answered from the network alone).

## Scenario Summary

| Question | Finding |
|---|---|
| Initial access | Fake download page for *Google Authenticator* (proven). User running the file is a strong assessment: the page was encrypted. |
| Affected host | One workstation: `DESKTOP-L8C5GSJ` / `10.1.17.215`, user `shutchenson`. No other internal host talked to the attacker. |
| C2 pattern | **584 beacons**: 580 answered `404`, only **4** answered `200` with a task. |
| Payloads | **9** files carved and hashed (SHA-256), from a VBScript loader to a DLL side-loading kit. |
| Traffic volume | Inbound **18,459,414 B** vs outbound **753,307 B** (about 24x more coming in). |
| Exfiltration | No large theft. Under 1 MB left the host, including three encrypted bursts of ~118 KB each that cannot be read. |
| Credentials | No network evidence of theft; memory theft can only be ruled out by host forensics. |

## Methodology

1. **Triage**: inventory and Suricata alerts in Zui to see what happened and in what order.
2. **Hunt**: Zeek logs (`conn`, `http`, `dns`, `ssl`, `files`, `kerberos`) to identify the victim, the lure, the beacon rhythm and the tasking responses.
3. **Carve**: NetworkMiner to extract transferred files, hash them, and decode the Base64 stages.
4. **Size and direction**: `nfpcapd` / `nfdump` flows to measure who sent how much to whom.
5. **Bytes**: Wireshark to confirm key frames, TLS details and exact timestamps.
6. **Correlate**: rebuild the full timeline and map it to MITRE ATT&CK.
7. **Contain**: containment steps and detection controls for the SOC.

## Tools

| Tool | Used for |
|---|---|
| Zui (Zeek + Suricata) | Log queries, alerts, beaconing analysis |
| NetworkMiner | File carving, hashes, hosts, credentials view |
| nfpcapd / nfdump | NetFlow-style volume and direction analysis |
| Wireshark | Frame-level verification, TLS and Kerberos details |

## Key Findings

### Attack chain

1. User downloads a fake *Google Authenticator* installer.
2. A small **VBScript loader** runs and pulls an in-memory **PowerShell beacon**.
3. The beacon checks in repeatedly; almost every answer is `404` (nothing to do).
4. First real task (19:47:01 UTC): download a **2009-era TeamViewer** with a **malicious `TV.dll`** next to it (DLL side-loading).
5. Persistence through the Startup folder; tools dropped under `C:\ProgramData\huo`.
6. Later **RunRH** tasks drop and run a script under `C:\ProgramData\jsLeow`.
7. Encrypted C2 over TLS to servers using **self-signed certificates** generated the same day (curve `secp521r1`).

### Indicators of Compromise (defanged)

**Network**

| Indicator | Role |
|---|---|
| `82[.]221[.]136[.]26` | Fake download page |
| `5[.]252[.]153[.]241` | Tool and tasking server (`hxxp://5[.]252[.]153[.]241/`) |
| `45[.]125[.]66[.]32` | Encrypted C2 |
| `45[.]125[.]66[.]252` | Encrypted C2 (same network) |
| `authenticatoor[.]org` | Look-alike domain seen during infection |
| `google-authenticator[.]burleson-appliance[.]net` | Fake Google Authenticator page |
| `appointedtimeagriculture[.]com` | Seen in victim DNS during infection |

**Files (SHA-256)**

| File | Size (B) | SHA-256 |
|---|---:|---|
| `264872` (VBScript loader) | 417 | `c74123dbccded43fda61651e102750b041d4c3af6fda88cd6436f9276653e103` |
| `29842.ps1` (beacon, in memory) | 1,512 | `b8ce40900788ea26b9e4c9af7efab533e8d39ed1370da09b93fcf72a16750ded` |
| Frame 8000 (first task) | 2,761 | `6f93e8127cc04a03ed697e5f2e044307688cbce0d323fd81872ed80976293d3b` |
| `TeamViewer.exe` (legitimate, 2009) | 4,380,968 | `904280f20d697d876ab90a1b74c0f22a83b859e8b0519cb411fda26f1642f53e` |
| `Teamviewer_Resource_fr.dll` (legitimate) | 668,968 | `9634ecaf469149379bba80a745f53d823948c41ce4e347860701cbdff6935192` |
| `TV.dll` (malicious) | 12,920 | `3448da03808f24568e6181011f8521c0713ea6160efd05bff20c43b091ff59f7` |
| `pas.ps1` (same code as beacon) | 1,553 | `a833f27c2bb4cad31344e70386c44b5c221f031d7cd2f2a6b8601919e790161e` |
| RunRH task 1 and 2 | 354,353 | `1f7d391630315c08e0fbadcb86b410a9737232870d17e6ffda030b495c0c55bc` |
| RunRH task 3 (modified) | 354,301 | `d63f0163a727b8bc2abe6d35b56468c5ac048b15c63c3faeba1dca054c3704bc` |

**Host**

- `C:\ProgramData\huo\`
- `C:\ProgramData\jsLeow\`

## MITRE ATT&CK Mapping

| Tactic | Techniques |
|---|---|
| Execution | T1204.002 User Execution, T1059.005 VBScript, T1059.001 PowerShell |
| Persistence | T1547.001 Startup Folder |
| Defense Evasion | T1027 Obfuscation, T1564.003 Hidden Window, T1036.005 Masquerading, **T1574.001 DLL Side-Loading** |
| Discovery | T1082 System Information Discovery |
| Command and Control | T1071.001 Web Protocols, T1105 Ingress Tool Transfer, T1219 Remote Access Software, T1573 Encrypted Channel, T1571 Non-Standard Port |
| Exfiltration | T1041 Exfiltration Over C2 Channel |

## Detection: What Would Have Caught SUNBURST in Week One

- **`dns.log`**: a server requesting new, long, random-looking names.
- **`conn.log`**: a server connecting to an external address it has never contacted before.
- **`ssl.log`**: a brand-new certificate, a rare name, or a connection repeating on a fixed rhythm.

## Lessons Learned

1. **Quiet is a signal.** 580 empty answers look like noise, but the rhythm itself is the evidence.
2. **Signed does not mean safe.** Hashes and reputation fail on new or trusted files; behaviour monitoring catches what they miss.
3. **Time is evidence.** The story is built on seconds (a task at 19:59:38, a connection at 19:59:46). Unsynchronised clocks break the chain.

## Repository Structure

```
.
├── report/        # Full investigation report (PDF)
├── memo/          # Two-page incident memo (PDF)
├── case-card/     # Case template, Golden (PDF)
├── evidence/      # Screenshots of the key commands and results
├── queries/       # commands.md: every command and query, exactly as run
├── iocs/          # iocs.csv (defanged) and sha256.csv
├── LICENSE
└── README.md
```

## Acknowledgements

Thanks to my instructors **Mohammed Baqer Hasan** and **Anmar Mohammed** for their guidance.

## Disclaimer

This project is for **educational purposes only**. It analyses a training PCAP provided by the bootcamp. **No PCAP file, malware sample or executable payload is included** in this repository; only hashes and defanged indicators are shared. Do not visit any indicator listed above.

## License

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). You may share and adapt with credit.
