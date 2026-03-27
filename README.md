<div align="center">

# 🪓 LogReaper v1.0

### High-Speed Log Analysis & Forensics Tool

<p>
  <img src="https://img.shields.io/badge/version-1.0.0-00ff00?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/patterns-500%2B-ff0000?style=for-the-badge" alt="Patterns">
  <img src="https://img.shields.io/badge/parsers-25-blue?style=for-the-badge" alt="Parsers">
  <img src="https://img.shields.io/badge/license-MIT-purple?style=for-the-badge" alt="License">
</p>

<p>
  <a href="https://github.com/bad-antics/nullsec-logreaper"><img src="https://img.shields.io/github/stars/bad-antics/nullsec-logreaper?style=social" alt="Stars"></a>
  <a href="https://github.com/bad-antics"><img src="https://img.shields.io/badge/NullSec-Toolkit-000000?style=flat-square&logo=github" alt="NullSec"></a>
</p>

*Blazing-fast log analysis for incident response, threat hunting, and forensic investigations*

</div>

---

## 🎬 Demo

<div align="center">

<img src="demo/demo.gif" alt="LogReaper Demo — analyzing a compromised web server" width="800">

<br>
<sub>LogReaper scanning a compromised web server — detecting SQLi, XSS, LFI, brute force, and privilege escalation in seconds</sub>

</div>

> **Try it yourself:** A sample attack log is included at [`demo/sample-attack.log`](demo/sample-attack.log)
> ```bash
> ./logreaper -A demo/sample-attack.log -v
> ```

---

## 🚀 Installation

```bash
# Clone the repository
git clone https://github.com/bad-antics/nullsec-logreaper.git
cd nullsec-logreaper

# Compile the source
make

# Run the binary
./logreaper --help
```

---

## 💻 Tech Stack

### Core
![C](https://img.shields.io/badge/C-A8B9CC?style=for-the-badge&logo=c&logoColor=black)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![POSIX](https://img.shields.io/badge/POSIX-000000?style=for-the-badge&logo=gnu&logoColor=white)

### Log Sources
![Syslog](https://img.shields.io/badge/Syslog-000000?style=for-the-badge&logo=linux&logoColor=white)
![Journald](https://img.shields.io/badge/Journald-0078D6?style=for-the-badge&logo=systemd&logoColor=white)
![Apache](https://img.shields.io/badge/Apache-D22128?style=for-the-badge&logo=apache&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?style=for-the-badge&logo=nginx&logoColor=white)
![AWS](https://img.shields.io/badge/CloudTrail-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)

### Output Formats
![JSON](https://img.shields.io/badge/JSON-000000?style=for-the-badge&logo=json&logoColor=white)
![CSV](https://img.shields.io/badge/CSV-217346?style=for-the-badge&logo=microsoftexcel&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-FF6600?style=for-the-badge&logo=elastic&logoColor=white)

---

## 🎯 Features

<table>
<tr>
<td width="50%" valign="top">

### 🔬 Analysis Modules (8)

| Module | Flag | Description |
|--------|:----:|-------------|
| **Auth Analysis** | `-a` | SSH brute force, sudo abuse |
| **Web Forensics** | `-w` | SQLi, XSS, path traversal |
| **Network Events** | `-n` | Firewall, connection anomalies |
| **System Events** | `-s` | User changes, service starts |
| **Timeline** | `-t` | Event correlation timeline |
| **IOC Extract** | `-i` | Extract IPs, domains, hashes |

</td>
</tr>
</table>