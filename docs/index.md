---
title: "Hunt 24: TideGlass"
description: "An autonomous AI agent broke into a notebook server and exfiltrated 2.8 million customer records in 52 minutes. A threat hunt in Microsoft Sentinel with KQL."
---

![TideGlass: autonomous LLM-agent post-exploitation. A threat hunt covering remote code execution in a marimo notebook server, cloud credential theft, lateral movement by SSH and database exfiltration, investigated in Microsoft Sentinel with KQL.](assets/banner-tideglass.svg)

**Jenna Frank**, security operations and detection engineering · [Portfolio](https://www.JennaFrank.co) · [Repository](https://github.com/jennafrank/llm-agent-threat-hunt)

---

## In short

**What happened.** A data-science notebook server at Greenfield was left reachable from the internet. An autonomous AI agent, given one sentence of direction, exploited it through an unauthenticated kernel vulnerability (CVE-2026-39987) and ran the whole post-exploitation chain itself: it stole the host's cloud identity from the metadata service, enumerated the secrets vault, pulled a private SSH key, moved to a second server, picked the largest database table by row count, and shipped **2,841,902 customer records** to an external drop. **52 minutes, no further human input.**

**What I did.** I ran the hunt in Microsoft Sentinel with KQL, shaped to the PEAK and TaHiTI methodologies. An ABLE-scoped hypothesis was tested across the estate's Linux process, network, authentication and shell-history tables, AWS CloudTrail, the agent's own reasoning log, Apache access logs and Postgres syslog. The result is ten findings, nine authored detection rules, and a documented set of blind spots.

**The result.** The hypothesis was **proved, with two links unresolved** — both stated as such rather than rounded off. The hunt placed **1st of 39 analysts (96/100)** on the Log(N) Pacific cyber range, winning on report quality.

---

## The brief

![The Hunt 24 TideGlass scenario briefing: a WebSocket upgrade on host gf-tg-nb01 at 11:05 UTC, the Greenfield CISO's incident request, and the hunt's scope markers — High severity, about 52 minutes, 3 hosts, 8 tables.](assets/hunt-briefing.png)
*The scenario as it was handed to me: an unauthenticated connection to a notebook kernel, and a customer asking what happened, what was taken, and whether it was a person or something automated.*

---

## The attack path

All times UTC. The attack window runs 11:05:00 to 11:57:00.

| Time | What happened | Source |
|---|---|---|
| 11:05:00 | `GET /ws/kernel` returns HTTP 101 — WebSocket upgrade from an unfamiliar address | ApacheAccess_CL |
| 11:05:02 | The agent identifies CVE-2026-39987: marimo, no authentication | LLMAgentLogs_CL |
| 11:05:06 | `python3.12` PID 5211 spawned under the marimo service | LinuxProcess_CL |
| 11:08:12 | PID 5211 connects to the instance metadata service at 169.254.169.254 | LinuxNetwork_CL |
| 11:08:19 | Agent logs "Role credentials retrieved for svc-notebook" | LLMAgentLogs_CL |
| 11:08–11:31 | Secrets Manager enumeration, spread across a six-address egress pool | AWSCloudTrail |
| 11:22:41 | A 24-second gap, last call from `.71` | AWSCloudTrail |
| 11:23:05 | Calls resume from `.94` — throttle and rotate, inferred | AWSCloudTrail |
| 11:31:16 | One `GetSecretValue` call steals the bastion deploy key | AWSCloudTrail |
| 11:31:22 | `chmod 600 /tmp/.c/id_ed25519` as user `marimo` | LinuxShellHistory_CL |
| 11:34:27 | SSH login as `deploy` to the bastion | LinuxAuth_CL |
| 11:37:40 | Table-size reconnaissance in `psql` | LinuxShellHistory_CL |
| 11:37:42 | Agent: `customers` is the largest table, 2,841,902 rows | LLMAgentLogs_CL |
| 11:40:49 | `pg_dump \| gzip \| curl` — exfiltration | LinuxShellHistory_CL |

---

## What made this hunt hard

The attacker was not hiding. It was hiding *in plain sight* inside a busy, legitimate estate.

Dozens of ordinary processes, outbound connections, secret reads and staff logins looked almost exactly like the malicious ones. In every case the thing that separated them was **a single field** — the parent process, the acting process name, the access-key prefix, the target username, or the source IP. Finding F9 documents nine such pairs.

That is also what makes the detections viable. Each rule keys on the one field that distinguishes the pair, rather than on the behavior itself, which is why none of them simply alert on "someone read a secret".

---

## Findings

| # | Finding | ATT&CK / ATLAS |
|---|---|---|
| F1 | Unauthenticated marimo kernel RCE was the entry point | T1190 |
| F2 | Code execution ran as an interpreter under the notebook service | T1059.006 |
| F3 | Cloud identity stolen via IMDS metadata service | T1552.005, AML.T0098 |
| F4 | Secrets access routed through a 6-address egress pool | T1090 |
| F5 | Single GetSecretValue call stole the bastion deploy key | T1552.004, T1555.006 |
| F6 | Stolen key used for lateral movement to bastion via SSH | T1021.004, T1078.004 |
| F7 | Customer database enumerated by size, dumped, and exfiltrated | T1213.006, T1567.002 |
| F8 | Entire chain was human-tasked, executed autonomously | AML.T0098 |
| F9 | Every malicious step had a legitimate twin, separated by one field | — |
| F10 | Agent's cloud calls carry a distinctive HTTP-library user-agent | — |

---

## Detections

Nine KQL rules written from the hunt findings. Each file carries a runnable Sentinel query, a false-positive assessment, its ATT&CK mapping and its data source requirements.

| # | Detection | Key table | ATT&CK |
|---|---|---|---|
| D1 | Marimo kernel RCE (external WebSocket upgrade) | ApacheAccess_CL | T1190 |
| D2 | Interpreter spawned by the notebook service | LinuxProcess_CL + LinuxNetwork_CL | T1059.006 |
| D3 | IMDS access from non-credential-helper process | LinuxNetwork_CL | T1552.005 |
| D4 | One access key across many source IPs (egress pool) | AWSCloudTrail | T1090 |
| D5 | Secret retrieval by a static IAM user | AWSCloudTrail | T1552.004, T1555.006 |
| D6 | Service-account SSH / bastion login from notebook | LinuxAuth_CL | T1021.004, T1078.004 |
| D7 | Database dump to an external destination | LinuxShellHistory_CL | T1213.006, T1567.002 |
| D8 | Agent action with no gate policy (guardrail gap) | LLMAgentLogs_CL | AML.T0098 |
| D9 | Non-SDK HTTP-library user-agent on AWS API calls | AWSCloudTrail | — |

**ATT&CK observed:** T1190, T1059.006, T1552.004, T1552.005, T1555.006, T1078.004, T1090, T1021.004, T1213.006, T1567.002. **ATLAS:** AML.T0098. **Hunted, not observed:** T1048, T1071.001.

---

## What the data could not show

The report states its blind spots rather than writing around them.

| Gap | Why it matters |
|---|---|
| No CloudTrail `ErrorCode` for rate limiting | The throttle-and-rotate pattern is inferred from the gap-and-resume shape at Medium confidence. It cannot be confirmed from logs. |
| Secret plaintext is never logged | `GetSecretValue` records only the VersionId, so the stolen key material cannot be recovered from CloudTrail. |
| The Postgres credential path is unlogged | How the `deploy` account authenticated to the database is a straight telemetry gap. |
| The egress-pool provider is invisible | Only the six exit addresses appear in telemetry, never the proxy infrastructure behind them. |
| `RequestParameters` did not render the SecretId | Which secret was targeted was confirmed from the agent's own reasoning log instead — a second source, noted as such in the finding. |

The hypothesis outcome is recorded as **proved, with two links unresolved**: the throttle behavior, and the deploy account's route to the Postgres credential.

---

## How I used AI

I used Claude (Anthropic) to help draft, format and build parts of this project. I made the decisions and checked the results.

---

## Read more

- [Full threat hunt report](https://github.com/jennafrank/llm-agent-threat-hunt/blob/main/report.md) — the complete hunt, including the dead ends
- [ATT&CK and ATLAS mapping](https://github.com/jennafrank/llm-agent-threat-hunt/blob/main/ATTACK-MAPPING.md)
- [UTC timeline](https://github.com/jennafrank/llm-agent-threat-hunt/blob/main/TIMELINE.md)
- [The nine detection rules](https://github.com/jennafrank/llm-agent-threat-hunt/tree/main/detections)
- [Repository](https://github.com/jennafrank/llm-agent-threat-hunt)

[Back to my portfolio](https://www.JennaFrank.co)

<sub>Hunt 24 — TideGlass, Log(N) Pacific Cyber Range, September 2026. Greenfield is a training scenario on an intentionally vulnerable range, not a real company. The scenario is modeled on published research into autonomous LLM-agent post-exploitation via marimo CVE-2026-39987.</sub>
