<div align="center">

<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoft-azure&logoColor=white"/>
<img src="https://img.shields.io/badge/NIST_SP_800--61r2-1A3A5C?style=for-the-badge&logo=nist&logoColor=white"/>
<img src="https://img.shields.io/badge/MITRE_ATT%26CK-C0392B?style=for-the-badge&logo=mitre&logoColor=white"/>
<img src="https://img.shields.io/badge/ISO_27035-27AE60?style=for-the-badge&logo=iso&logoColor=white"/>
<img src="https://img.shields.io/badge/CIS_Benchmark-F39C12?style=for-the-badge&logoColor=white"/>

# 🔴 Azure Cloud Security Breach — Incident Response Plan

**Author:** Collins Gora | Cloud Security Engineer · SOC Analyst · GRC Practitioner
**Organisation:** Mancollins Trading (Pty) Ltd
**Version:** 3.0 | March 2026
**Certifications:** CompTIA Security+ · Network+ · AZ-900 · SC-900 · SOC Level 1

[![TryHackMe](https://img.shields.io/badge/TryHackMe-Top_3%25_South_Africa-red?style=flat-square&logo=tryhackme)](https://tryhackme.com)
[![AZ-104](https://img.shields.io/badge/AZ--104-In_Progress-blue?style=flat-square&logo=microsoft-azure)](https://learn.microsoft.com/en-us/certifications/exams/az-104/)
[![AZ-500](https://img.shields.io/badge/AZ--500-In_Progress-blue?style=flat-square&logo=microsoft-azure)](https://learn.microsoft.com/en-us/certifications/exams/az-500/)

</div>

---

> ⚠️ **Active breach? Skip to [Phase 3 — Containment](./docs/03-containment.md) immediately. Return here after the threat is neutralised.**

---

## 📋 Table of Contents

| # | Section | Description |
|---|---------|-------------|
| 1 | [Overview & Architecture](#overview--architecture) | IRP lifecycle, scope, framework alignment |
| 2 | [Severity Classification](#severity-classification) | SEV-1 to SEV-4 with response SLAs |
| 3 | [Breach Categories & MITRE Mapping](#breach-categories--mitre-attck-mapping) | Attack types mapped to ATT&CK techniques |
| 4 | [IRP Phases](#irp-phases) | 7-phase response lifecycle |
| 5 | [Roles & Responsibilities](#roles--responsibilities) | Who does what during an incident |
| 6 | [Quick Reference Runbooks](./runbooks/) | Copy-paste CLI commands per scenario |
| 7 | [KQL Query Library](./kql-queries/) | Sentinel/Log Analytics investigation queries |
| 8 | [Evidence & Chain of Custody](./evidence/) | Collection commands and custody templates |
| 9 | [Templates](./templates/) | Incident log, PIR, stakeholder comms |
| 10 | [References](#references--standards) | NIST, MITRE, ISO, CIS, POPIA |

---

## Overview & Architecture

### IRP Lifecycle — Full 7-Phase Flow

```mermaid
flowchart TD
    A([🔍 Threat Detected]) --> B{Validate Alert}
    B -->|False Positive| Z([✅ Close & Document])
    B -->|Confirmed| C[📢 Declare Incident\nAssign Severity + IC]

    C --> D[Phase 1\n🛡️ PREPARATION\nControls in place before breach]
    D --> E[Phase 2\n🔍 DETECTION\nIdentify & triage the threat]
    E --> F[Phase 3\n🛑 CONTAINMENT\nStop the bleeding]
    F --> G[Phase 4\n🔎 INVESTIGATION\nForensics & attack path]
    G --> H[Phase 5\n🧹 ERADICATION\nRemove all attacker presence]
    H --> I[Phase 6\n♻️ RECOVERY\nRestore clean services]
    I --> J[Phase 7\n📊 POST-INCIDENT REVIEW\nBlameless retrospective]
    J --> K([📁 Lessons Applied\nControls Updated])

    F -.->|Evidence collected first| G
    G -.->|Scope changes| F

    style A fill:#C0392B,color:#fff,stroke:#922B21
    style B fill:#F39C12,color:#fff,stroke:#D68910
    style C fill:#1A3A5C,color:#fff,stroke:#0D1F33
    style D fill:#2E75B6,color:#fff,stroke:#1A4D80
    style E fill:#2E75B6,color:#fff,stroke:#1A4D80
    style F fill:#C0392B,color:#fff,stroke:#922B21
    style G fill:#8E44AD,color:#fff,stroke:#6C3483
    style H fill:#D35400,color:#fff,stroke:#9C3A00
    style I fill:#27AE60,color:#fff,stroke:#1D8348
    style J fill:#1A3A5C,color:#fff,stroke:#0D1F33
    style K fill:#27AE60,color:#fff,stroke:#1D8348
    style Z fill:#7F8C8D,color:#fff,stroke:#5D6D7E
```

### Azure Security Architecture — Defence in Depth

```mermaid
graph TB
    subgraph INTERNET["🌐 Internet / External Threats"]
        ATK([👤 Threat Actor])
    end

    subgraph PERIMETER["🔒 Perimeter Layer"]
        FW[Azure Firewall\nDDoS Protection]
        WAF[Application Gateway\nWAF v2]
    end

    subgraph IDENTITY["🪪 Identity Layer — Zero Trust"]
        CA[Conditional Access\nPolicies]
        PIM[Privileged Identity\nManagement PIM]
        IDP[Identity Protection\nRisk Policies]
    end

    subgraph WORKLOAD["⚙️ Workload Layer"]
        VM[Virtual Machines\nDefender for Servers]
        AKS[AKS Containers\nDefender for Containers]
        APP[App Services\nDefender for App Service]
    end

    subgraph DATA["💾 Data Layer"]
        KV[Key Vault\nPurge Protection]
        SA[Storage Accounts\nPrivate Endpoints]
        SQL[Azure SQL\nDefender for SQL]
    end

    subgraph DETECTION["🔭 Detection & Response Layer"]
        MDC[Microsoft Defender\nfor Cloud]
        SENT[Microsoft Sentinel\nSIEM / SOAR]
        MON[Azure Monitor\nActivity Log Alerts]
    end

    ATK -->|Attack vectors| FW
    ATK -->|Phishing / Credential| CA
    FW --> WAF
    WAF --> WORKLOAD
    CA --> PIM
    PIM --> WORKLOAD
    IDP --> CA
    WORKLOAD --> DATA
    WORKLOAD --> MDC
    IDENTITY --> MDC
    DATA --> MDC
    MDC --> SENT
    MON --> SENT
    SENT -->|🚨 Alert| IRP([IRP Triggered])

    style INTERNET fill:#FADBD8,stroke:#C0392B
    style PERIMETER fill:#FDEBD0,stroke:#D35400
    style IDENTITY fill:#EBF5FB,stroke:#2E75B6
    style WORKLOAD fill:#E9F7EF,stroke:#27AE60
    style DATA fill:#F5EEF8,stroke:#8E44AD
    style DETECTION fill:#EBF4FB,stroke:#1A3A5C
    style IRP fill:#C0392B,color:#fff,stroke:#922B21
```

---

## Severity Classification

```mermaid
quadrantChart
    title Azure Incident Severity — Impact vs Urgency
    x-axis Low Urgency --> High Urgency
    y-axis Low Impact --> High Impact
    quadrant-1 SEV-1 CRITICAL
    quadrant-2 SEV-2 HIGH
    quadrant-3 SEV-4 LOW
    quadrant-4 SEV-3 MEDIUM
    Ransomware Deployed: [0.95, 0.95]
    Full Tenant Compromise: [0.90, 0.98]
    Global Admin Breach: [0.85, 0.90]
    Active Data Exfiltration: [0.88, 0.85]
    Privilege Escalation: [0.75, 0.80]
    Lateral Movement: [0.70, 0.75]
    Suspicious Sign-in: [0.45, 0.50]
    Single Resource Compromise: [0.50, 0.55]
    Failed Brute Force: [0.25, 0.30]
    Policy Violation: [0.20, 0.25]
    Misconfiguration Detected: [0.30, 0.20]
```

| Severity | Code | Description | Response SLA | Escalation |
|----------|------|-------------|-------------|------------|
| 🔴 | **SEV-1 CRITICAL** | Ransomware, full tenant compromise, active exfiltration | **15 minutes** | IC + All Hands |
| 🟠 | **SEV-2 HIGH** | Privileged account breach, lateral movement, data exposure | **1 hour** | IC + Security Lead |
| 🟡 | **SEV-3 MEDIUM** | Suspicious sign-ins, single resource compromise, anomalous API calls | **4 hours** | Security Analyst |
| 🟢 | **SEV-4 LOW** | Policy violation, failed attacks, misconfiguration | **24 hours** | On-call Analyst |

---

## Breach Categories & MITRE ATT&CK Mapping

```mermaid
mindmap
  root((Azure Breach\nCategories))
    Identity
      T1078 Valid Accounts
      T1110 Brute Force
      T1556 Modify Auth
    Privilege Escalation
      T1548 Abuse Elevation
      T1098 Account Manipulation
      T1136 Create Account
    Data Access
      T1530 Cloud Storage Data
      T1552 Unsecured Credentials
      T1213 Data from Info Repos
    Persistence
      T1098.001 Add Cloud Credentials
      T1136.003 Cloud Account Creation
      T1525 Implant in Image
    Exfiltration
      T1048 Alt Protocol Exfil
      T1567 Exfil to Web Service
      T1537 Transfer to Cloud Acct
    Impact
      T1496 Resource Hijacking
      T1490 Inhibit Recovery
      T1486 Data Encrypted
```

| Breach Category | Common Indicators | MITRE Technique | Default Severity |
|----------------|------------------|----------------|-----------------|
| **Identity Compromise** | Impossible travel, MFA bypass, unfamiliar IP | T1078 – Valid Accounts | SEV-2 |
| **Service Principal Abuse** | New credentials on SP, unexpected API calls | T1098.001 – Add Cloud Credentials | SEV-2 |
| **Privilege Escalation** | New Owner role, PIM abuse, new Global Admin | T1548 – Abuse Elevation Control | SEV-1 |
| **Tenant Backdoor** | New federation trust, rogue enterprise app | T1136.003 – Cloud Account Creation | SEV-1 |
| **Storage Exfiltration** | Public blob access, mass download, SAS token spike | T1530 – Data from Cloud Storage | SEV-2 |
| **VM Ransomware / Mining** | Crypto-mining, C2 beaconing, high outbound traffic | T1496 – Resource Hijacking | SEV-1 |
| **Key Vault Breach** | Secrets accessed by unknown identity | T1552.001 – Credentials in Files | SEV-2 |
| **Secrets Exposure** | API key in logs, PAT in commit history | T1552.004 – Private Keys | SEV-2 |
| **Network Exfiltration** | NSG rules modified, unexpected public IP | T1048 – Exfil Over Alt Protocol | SEV-2 |
| **Supply Chain Attack** | Compromised dependency, malicious pipeline step | T1195 – Supply Chain Compromise | SEV-1 |

---

## IRP Phases

### Phase Decision Tree

```mermaid
flowchart LR
    A[Alert Fires] --> B{Is it real?}
    B -->|No| Z[Document\nClose Ticket]
    B -->|Yes| C{Severity?}

    C -->|SEV-1| D1[15 min\nAll hands]
    C -->|SEV-2| D2[1 hour\nSecurity lead]
    C -->|SEV-3| D3[4 hours\nAnalyst]
    C -->|SEV-4| D4[24 hours\nOn-call]

    D1 --> E[Collect\nEvidence First]
    D2 --> E
    D3 --> E
    D4 --> E

    E --> F[Contain]
    F --> G[Investigate]
    G --> H{Scope\ncomplete?}
    H -->|No| G
    H -->|Yes| I[Eradicate]
    I --> J[Verify Clean]
    J --> K[Recover]
    K --> L[PIR]

    style D1 fill:#C0392B,color:#fff
    style D2 fill:#D35400,color:#fff
    style D3 fill:#F39C12,color:#fff
    style D4 fill:#27AE60,color:#fff
```

| Phase | Name | Key Actions | Docs |
|-------|------|-------------|------|
| 1 | 🛡️ Preparation | Pre-breach controls, monitoring setup, backup validation | [→ docs/01-preparation.md](./docs/01-preparation.md) |
| 2 | 🔍 Detection | Alert triage, scope assessment, incident declaration | [→ docs/02-detection.md](./docs/02-detection.md) |
| 3 | 🛑 Containment | Identity lockout, network isolation, secret rotation | [→ docs/03-containment.md](./docs/03-containment.md) |
| 4 | 🔎 Investigation | KQL forensics, attack path reconstruction, MITRE mapping | [→ docs/04-investigation.md](./docs/04-investigation.md) |
| 5 | 🧹 Eradication | Remove persistence, clean resources, verify IOC-free | [→ docs/05-eradication.md](./docs/05-eradication.md) |
| 6 | ♻️ Recovery | Restore from clean backup, validate, re-enable services | [→ docs/06-recovery.md](./docs/06-recovery.md) |
| 7 | 📊 Post-Incident Review | Blameless PIR, lessons learned, control improvements | [→ docs/07-post-incident-review.md](./docs/07-post-incident-review.md) |

---

## Roles & Responsibilities

```mermaid
graph LR
    IC[👑 Incident Commander\nDecision authority\nExternal comms owner]
    SA[🔍 Security Analyst\nKQL investigation\nAlert triage]
    CL[☁️ Cloud Lead\nCLI containment\nResource isolation]
    IL[🪪 IAM Lead\nEntra ID\nRole cleanup]
    DL[🛠️ DevOps Lead\nSecrets rotation\nPipeline review]
    CM[📣 Comms Lead\nStakeholder updates\nRegulatory notices]

    IC --> SA
    IC --> CL
    IC --> IL
    IC --> DL
    IC --> CM
    SA -.->|Findings| IC
    CL -.->|Actions| IC
    IL -.->|Actions| IC

    style IC fill:#1A3A5C,color:#fff
    style SA fill:#2E75B6,color:#fff
    style CL fill:#8E44AD,color:#fff
    style IL fill:#D35400,color:#fff
    style DL fill:#27AE60,color:#fff
    style CM fill:#7F8C8D,color:#fff
```

---

## Repository Structure

```
azure-breach-irp/
├── README.md                          ← You are here
├── docs/
│   ├── 01-preparation.md              ← Pre-breach readiness checklist
│   ├── 02-detection.md                ← Triage & incident declaration
│   ├── 03-containment.md              ← CLI containment commands
│   ├── 04-investigation.md            ← Forensics & KQL queries
│   ├── 05-eradication.md              ← Eradication checklist
│   ├── 06-recovery.md                 ← Recovery steps & validation
│   └── 07-post-incident-review.md     ← PIR agenda & action items
├── runbooks/
│   ├── RB-01-compromised-global-admin.md
│   ├── RB-02-ransomware-azure-vm.md
│   ├── RB-03-secrets-exposed.md
│   └── RB-04-mass-blob-exfiltration.md
├── kql-queries/
│   ├── identity-investigation.kql
│   ├── privilege-escalation.kql
│   ├── data-exfiltration.kql
│   └── vm-network-forensics.kql
├── evidence/
│   ├── collection-commands.sh
│   └── chain-of-custody-template.md
└── templates/
    ├── incident-log-template.md
    ├── pir-template.md
    └── stakeholder-comms-template.md
```

---

## References & Standards

| Standard | Description |
|----------|-------------|
| [NIST SP 800-61r2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf) | Computer Security Incident Handling Guide |
| [MITRE ATT&CK Cloud](https://attack.mitre.org/matrices/enterprise/cloud/azure/) | Adversary tactics & techniques — Azure |
| [ISO/IEC 27035](https://www.iso.org/standard/78974.html) | Information security incident management |
| [CIS Azure Benchmark](https://www.cisecurity.org/benchmark/azure) | Azure security configuration best practices |
| [Microsoft Sentinel Playbooks](https://learn.microsoft.com/en-us/azure/sentinel/incident-response-playbooks) | Official Microsoft SOAR playbooks |
| [Entra ID Security Ops](https://learn.microsoft.com/en-us/entra/architecture/security-operations-introduction) | Identity incident investigation guide |
| [POPIA — Information Regulator](https://www.justice.gov.za/inforeg/) | South African data protection law |
| [Microsoft MSRC](https://www.microsoft.com/en-us/msrc) | Microsoft Security Response Center |

---

## Reporting a Security Issue

Found a vulnerability? **Do not open a public issue.**

Report via: **[security disclosure channel / email]**

Expected response: acknowledgement within **48 hours**, resolution timeline within **5 business days**.

---

<div align="center">

**Maintained by Collins Gora**
[LinkedIn](https://linkedin.com/in/your-profile) · [TryHackMe](https://tryhackme.com) · [GitHub](https://github.com/your-username)

*Reviewed after every SEV-1/SEV-2 incident · Updated quarterly*
*Version 3.0 · March 2026 · CONFIDENTIAL*

</div>
