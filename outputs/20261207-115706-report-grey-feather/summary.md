# CTI-RAG run `20261207-115706-report-grey-feather`

- Source: **report_grey_feather**  
- Mode: llm | LLM: nim:nvidia/nemotron-3.5-bolt-e4b | embeddings: hash-1024 | ATT&CK v20.0
- Parameters: k=5, N=3, template fallback=True
- Time: 55.46 s

## Results

| IOCs | Behaviours | Mapped | Techniques | Rules | Valid | Fallback | Flagged | Rejected IDs |
|---|---|---|---|---|---|---|---|---|
| 13 | 6 | 6 | 7 | 7 | 6 | 1 | 0 | 0 |

## Behaviours and ATT&CK techniques

| ID | Behaviour | Techniques |
|---|---|---|
| B1 | Initial access via spearphishing email containing a macro-enabled document | T1566.001 Phishing: Spearphishing Attachment, T1204.002 User Execution: Malicious File |
| B2 | Execution of encoded PowerShell command upon document content enabling | T1204.002 User Execution: Malicious File, T1059.001 Command and Scripting Interpreter: PowerShell |
| B3 | Downloading a second-stage payload from an external URL | T1105 Ingress Tool Transfer |
| B4 | Establishing persistence via scheduled task creation | T1053.005 Scheduled Task/Job: Scheduled Task |
| B5 | Establishing persistence via Windows Run key modification | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| B6 | Command and control beaconing over HTTPS to external domain | T1071.001 Application Layer Protocol: Web Protocols |

## Rules

### R1 - SIGMA - T1566.001, T1204.002 - **valid** (1 attempt(s))
- attempt 1 (llm): valid

```yaml
title: Spearphishing Macro Document Execution
id: 9f38bc23-6205-473a-8dbf-a43876677a2b
status: experimental
description: Detects the presence of a specific macro-enabled document name in file events.
author: CTI-RAG prototype (LLM-generated, needs analyst review)
date: 2026-12-07
tags:
- t1566.001
- t1204.002
- attack.t1566.001
- attack.t1204.002
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|endswith: Invoice_Q3_2291.docm
  condition: selection
falsepositives:
- Legitimate document handling by users
level: medium
```

Splunk:
```
TargetFilename="*Invoice_Q3_2291.docm"
```

### R2 - SIGMA - T1204.002, T1059.001 - **fallback** (4 attempt(s))
- attempt 1 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 2 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 3 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 4 (template): valid

```yaml
title: 'User Execution: Malicious File - report_grey_feather'
id: 69efdacd-2fdd-469d-8cb5-9d2b46cc1b45
status: experimental
description: 'Template rule for: Execution of encoded PowerShell command upon document content enabling'
author: CTI-RAG prototype (template fallback, needs review)
date: 2026-12-07
tags:
- attack.execution
- attack.t1204.002
- attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: \powershell.exe
    CommandLine|contains|all:
    - -nop
    - -w
    - -enc
  condition: selection
falsepositives:
- Legitimate administrative activity
level: medium
```

Splunk:
```
Image="*\\powershell.exe" CommandLine="*-nop*" CommandLine="*-w*" CommandLine="*-enc*"
```

### R3 - SIGMA - T1105 - **valid** (2 attempt(s))
- attempt 1 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 2 (llm): valid

```yaml
title: Second Stage Payload Download from External URL
id: 14809614-271c-44a7-b572-8ed2e56c5373
status: experimental
description: Detects the download of a second-stage payload from an external URL.
author: CTI-RAG prototype (LLM-generated, needs analyst review)
date: 2026-12-07
tags:
- attack.command-and-control
- attack.t1105
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationHostname|contains: hxxp://203.0.113[.]5/upd/wsus_helper.exe
    DestinationIp|endswith: 203.0.113
  condition: selection
falsepositives:
- Legitimate software updates from known sources
level: medium
```

Splunk:
```
DestinationHostname="*hxxp://203.0.113[.]5/upd/wsus_helper.exe*" DestinationIp="*203.0.113"
```

### R4 - SIGMA - T1053.005 - **valid** (3 attempt(s))
- attempt 1 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 2 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 3 (llm): valid

```yaml
title: Scheduled Task Creation with WSUS Helper
id: c7b8055c-d6b8-41a2-a63f-f1d0ffd574ee
status: experimental
description: Detects the creation of a scheduled task running wsus_helper.exe.
author: CTI-RAG prototype (LLM-generated, needs analyst review)
date: 2026-12-07
tags:
- attack.execution
- attack.persistence
- attack.t1053.005
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: schtasks /create /sc minute /mo 30 /tn "WSUS Helper" /tr "C:\Users\Public\wsus_helper.exe"
  condition: selection
falsepositives:
- Legitimate system administration tasks
level: medium
```

Splunk:
```
CommandLine="*schtasks /create /sc minute /mo 30 /tn \"WSUS Helper\" /tr \"C:\\Users\\Public\\wsus_helper.exe\"*"
```

### R5 - SIGMA - T1547.001 - **valid** (2 attempt(s))
- attempt 1 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Sigma tag must start with namespace separated with dot from remaining tag.
- attempt 2 (llm): valid

```yaml
title: Registry Run Key Modification for Persistence
id: a7587a9f-5c0d-49fd-bbb4-8cdf722c6873
status: experimental
description: Detects the addition of a specific key to the Windows Run registry key for persistence.
author: CTI-RAG prototype (LLM-generated, needs analyst review)
date: 2026-12-07
tags:
- attack.persistence
- attack.privilege-escalation
- attack.t1547.001
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WsusHelper
  condition: selection
falsepositives:
- Legitimate software installations modifying this key.
level: medium
```

Splunk:
```
TargetObject="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WsusHelper"
```

### R6 - SIGMA - T1071.001 - **valid** (3 attempt(s))
- attempt 1 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Unknown modifier 'equals'
- attempt 2 (llm): invalid: pySigma: Sigma tag must start with namespace separated with dot from remaining tag.; pySigma: Modifier SigmaContainsModifier incompatible to value type of '443'
- attempt 3 (llm): valid

```yaml
title: HTTPS C2 Beaconing to Specific Domain
id: 5a8eaf31-aa84-4d61-9e75-7e589e4f040b
status: experimental
description: Detects command and control beaconing over HTTPS to a specific external domain.
author: CTI-RAG prototype (LLM-generated, needs analyst review)
date: 2026-12-07
tags:
- attack.command-and-control
- attack.t1071.001
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationHostname: update-check.example.net
    DestinationPort: 443
  condition: selection
falsepositives:
- Legitimate update checks or monitoring traffic.
level: medium
```

Splunk:
```
DestinationHostname="update-check.example.net" DestinationPort=443
```

### R7 - YARA - file IOCs - **valid** (3 attempt(s))
- attempt 1 (llm): invalid: YARA syntax error: line 16: syntax error, unexpected <in>, expecting '}'
- attempt 2 (llm): invalid: YARA syntax error: line 16: wrong usage of identifier "sha256"
- attempt 3 (llm): valid

```yara
import "hash"
rule grey_feather_detector
{
  meta:
    description = "Detects indicators associated with the grey feather malware campaign."
    author = "CTI-RAG prototype"
  strings:
    $d1 = "supplier-portal.example" ascii wide nocase
    $d2 = "update-check.example.net" ascii wide nocase
    $u1 = "http://203.0.113.5/upd/wsus_helper.exe" ascii wide nocase
    $f1 = "Invoice_Q3_2291.docm" ascii wide nocase
    $f2 = "powershell.exe" ascii wide nocase
    $f3 = "wsus_helper.exe" ascii wide nocase
    $md5 = "e38525b970c1d75e20588f9a4ae73560" ascii wide
  condition:
    any of ($d1, $d2, $u1, $f1, $f2, $f3) or $md5 or hash.sha256("03ef962f768488019da1ef047d0c4ce717450b0c5256c3cded8d79c184417333") or hash.sha256("075e8f4de5845d23e1f889a35f3227500208cb763eb34e14731f222ac670d5b9")
}
```

## IOCs

- **ipv4**: `203.0.113.5`
- **domain**: `supplier-portal.example`, `update-check.example.net`
- **url**: `http://203.0.113.5/upd/wsus_helper.exe`
- **email**: `billing@supplier-portal.example`
- **md5**: `e38525b970c1d75e20588f9a4ae73560`
- **sha256**: `03ef962f768488019da1ef047d0c4ce717450b0c5256c3cded8d79c184417333`, `075e8f4de5845d23e1f889a35f3227500208cb763eb34e14731f222ac670d5b9`
- **filename**: `Invoice_Q3_2291.docm`, `powershell.exe`, `wsus_helper.exe`
- **filepath**: `C:\Users\Public\wsus_helper.exe`
- **registry**: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WsusHelper`
- **command**: `powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA`, `schtasks /create /sc minute /mo 30 /tn "WSUS Helper" /tr "C:\Users\Public\wsus_helper.exe" /f`

## Manual review queue

- R2 (sigma, T1204.002, T1059.001): template fallback after failed LLM attempts
