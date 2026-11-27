# Excerpt: CISA AA26-281A — Linux SoftEther / office-cli

- **Source:** [Chinese Government-linked Cyber Threat Actors Combine Automated and Hands-on Hacking Tools to Steal Sensitive Data](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-281a)
- **Retrieved:** 2026-11-27
- **License:** U.S. government work (public domain)
- **Storage:** excerpt (Linux/Unix SoftEther staging, Unix shell, related hashes)
- **Note:** Sibling swap from AA23-353A BlackCat for `happy_path_linux` — BlackCat CSA lacks Linux execution ATT&CK IDs; this advisory documents `curl`/`wget` SoftEther staging, Bash, and `T1059.004`.

## Selected indicators retained for evaluation

- ATT&CK: T1059.004, T1133
- Domain (defanged in source): 98aiblog[.]com
- SHA256 (`conhost.exe` SoftEther): b1552703ff0035f197c22cdb3a514bb6aa45ec98de3ef5409faab0978f18c35e
- YARA-oriented strings present below: SoftEther, office-cli, curl, wget, Bash


### Segment 1

```
Application Programming Interface (API); 

Messaging Application Programming Interface (MAPI); 

PowerShell; 

Autodiscover; and  

Microsoft-Server-ActiveSync. 

Network defenders should include these interfaces when defending against EBurst. 

Persistence 

To establish persistence, the threat actors install virtual private network (VPN) software clients on victim devices [

T1133

] to obfuscate command and control (C2) communications or other actions, further preventing victims from attributing malicious network activity. 

The threat actors typically download SoftEther installers onto victim devices from threat actor-controlled infrastructure using PowerShell or LOTL binaries for Windows Systems [

T1059.001

]. For Linux/Unix distributions, the threat actors download SoftEther installers via 
curl
 or 
wget
. For either operating system, the actors configure the SoftEther client to automatically reconnect on startup. They often name the installers 
conhost.exe
 or 
dllhost.exe
 to appear as common Windows executables [

T1036.003

]. Additionally, endpoint detection software is less likely to flag SoftEther because it is a legitimate VPN software. 

In some observed cases, the threat actors stored the SoftEther program directly on the server. Analysis of these servers revealed victim domains and subdomains that hosted the SoftEther connections: 

98aiblog[.]com; 

hmbcloud[.]com; 

hmbcloud[.]net; 

hmbiplc-01[.]com; 

iepl.node[.]cm;  

javacheck.ooguy[.]com; 

javaupdate.giize[.]com; 

sexytube0[.]com; and 

twimg.co[.]uk. 

The threat actors use SoftEther to maintain persistent remote access to victim devices to enable data exfiltration. The FBI observed the threat actors installing the client on the end-user’s system, which connected to the C2 server using one of the identified domains, subdomains, or the server’s IP address. The threat actors also accessed other targets, including cybersecurity websites, connected to these hubs. 

Collection and Exfiltration 

The FBI observed the threat actors downloading databases or manually pulling data from the victim emails and staging the exfiltration data with discreet file names to minimize detection of the MySQL email dump. Some of these names include: 

001.gif
; 

All_scanner_vXX.pl.gz
 (XX represents either a one- or two-digit number); 

Css.js
; 

Include.png
; 

M2k.js
; 

M2k_list.js
; and 

M2k_ui_adm.js
. 

Curlc4.txt 

The FBI observed that the threat actors created a bot using the PHP script Curlc4.txt to obtain emails from victims. The script is specifically designed to interface with the Microsoft EWS API, which allows the threat actors to access email and content items, such as calendars and contacts [

T1114.002

]. 

Based on observations, the script appears to be stand-alone rather than installed on a compromised device. The script uploaded emails to a remote server [

T1020

], obfuscating many of the directories and files it created, and changed the name of the child process to 
crypto
. 

The script downloaded the original file from https://upl.natcloudservice[.]com using IP address 
149.28.132[.]137
. The main C2 domain for the bot was natcloudservice[.]com, and the domain communicated with https://natcloudservice[.]com/ews and upl.natcloudservice[.]com/ews. Before exfiltration, the bot compressed emails. In some instances, the threat actor also used a password to encrypt emails using RC4 or AES-128-CBC [

T1560.003

]. 

The PHP script took up to two command-line arguments. The first argument appeared to be the root directory where the scripts execute. If the first argument was not supplied, then the script searched for a writeable directory [
```

### Segment 2

```
1.2.840.113556.1.4.90; 

1.2.840.113556.1.4.94; and 

1.2.840.113556.1.4.96. 

Data Exfiltration 

The FBI recovered an archived email database the threat actors used to target email accounts of victim organizations. The threat actors collect account credentials and exfiltrate victim email data from on-premise systems and cloud-based services. Observed victims of email data theft included government organizations, law enforcement agencies, healthcare systems, and religious institutions located in Southeast Asia. In some instances, the threat actors restricted access to the exfiltrated data to only IP addresses from Xiamen, China. 

Office-cli Program

The threat actors use a command-line utility 
office-cli
 [
T1059.004
] to continuously target and access Microsoft Outlook 365 email accounts to exfiltrate emails across different time periods. The threat actors occasionally update these accounts and swap them for the most recent accounts. The threat actors use 
office-cli
 to automate access and exfiltration of mail content using configuration files, such as 
client_id
, 
tenant_id
, and 
secret
.

The FBI observed the threat actors executing 
office-cli
 from the command line or by running it from a Bash script. In both instances, the threat actors place the JSON files required to access the mailboxes in the config directory. Additionally, 
office-cli
 saves data gathered from the victims in a subdirectory of the dump directory. The threat actors evade detection when using this program by using legitimate access methods.

The threat actors maintain a custom web application that provides third-party access to stolen email content. Users of this application can pass specific arguments in URLs to see email content for specific accounts.

Indicators of Compromise 

See 

Appendix A: Indicators of Compromise

 for a list of all observed indicators.

MITRE ATT&CK Tactics and Techniques

See 

Table 2

 to 

Table 9

 for all referenced threat actor tactics and techniques in this advisory. For assistance with mapping malicious cyber activity to the MITRE ATT&CK framework, see CISA and MITRE ATT&CK’s 
Best Practices for MITRE ATT&CK Mapping
 and CISA’s 
Decider Tool
.

Table 2. Reconnaissance 

Technique Title 

ID 

Use 

Active Scanning: Vulnerability Scanning 

T1595.002

 

The threat actors leverage several scanning tools to find vulnerabilities in networks and web-based applications. 

Table 3. Initial Access 

Technique Title 

ID 

Use 

Drive-by Compromise 

T1189

 

The threat actors execute XSS attacks to leverage an unwitting third-party application to modify content on a webpage. 

Table 4. Execution 

Technique Title 

ID 

Use 

Command and Scripting Interpreter: PowerShell 

T1059.001

 

The threat actors typically download SoftEther installers onto victim devices from threat actor controlled infrastructure using PowerShell. 

Command and Scripting Interpreter: Unix Shell 

T1059.004

 

The threat actors use 
office-cli
, a Linux-based binary, to continuously target and access Microsoft Outlook 365 accounts. 
Office-cli
 automates exfiltration of mail content using configuration files, including account credentials. 

Command and Scripting Interpreter: Python 

T1059.006

 

The threat actors gain access to victim networks and cloud-based services primary through command-line utility tools based on exploit codes written in Python. 

Command and Scripting Interpreter: JavaScript 

T1059.007

 

The threat actors use JavaScript to execute XSS attacks. 

Table 5. Persistence
```

### Segment 3

```
1.2.840.113556.1.4.609; 

1.2.840.113556.1.4.656; 

1.2.840.113556.1.4.8; 

1.2.840.113556.1.4.90; 

1.2.840.113556.1.4.94; and 

1.2.840.113556.1.4.96. 

Data Exfiltration 

The FBI recovered an archived email database the threat actors used to target email accounts of victim organizations. The threat actors collect account credentials and exfiltrate victim email data from on-premise systems and cloud-based services. Observed victims of email data theft included government organizations, law enforcement agencies, healthcare systems, and religious institutions located in Southeast Asia. In some instances, the threat actors restricted access to the exfiltrated data to only IP addresses from Xiamen, China. 

Office-cli Program

The threat actors use a command-line utility 
office-cli
 [
T1059.004
] to continuously target and access Microsoft Outlook 365 email accounts to exfiltrate emails across different time periods. The threat actors occasionally update these accounts and swap them for the most recent accounts. The threat actors use 
office-cli
 to automate access and exfiltration of mail content using configuration files, such as 
client_id
, 
tenant_id
, and 
secret
.

The FBI observed the threat actors executing 
office-cli
 from the command line or by running it from a Bash script. In both instances, the threat actors place the JSON files required to access the mailboxes in the config directory. Additionally, 
office-cli
 saves data gathered from the victims in a subdirectory of the dump directory. The threat actors evade detection when using this program by using legitimate access methods.

The threat actors maintain a custom web application that provides third-party access to stolen email content. Users of this application can pass specific arguments in URLs to see email content for specific accounts.

Indicators of Compromise 

See 

Appendix A: Indicators of Compromise

 for a list of all observed indicators.

MITRE ATT&CK Tactics and Techniques

See 

Table 2

 to 

Table 9

 for all referenced threat actor tactics and techniques in this advisory. For assistance with mapping malicious cyber activity to the MITRE ATT&CK framework, see CISA and MITRE ATT&CK’s 
Best Practices for MITRE ATT&CK Mapping
 and CISA’s 
Decider Tool
.

Table 2. Reconnaissance 

Technique Title 

ID 

Use 

Active Scanning: Vulnerability Scanning 

T1595.002

 

The threat actors leverage several scanning tools to find vulnerabilities in networks and web-based applications. 

Table 3. Initial Access 

Technique Title 

ID 

Use 

Drive-by Compromise 

T1189

 

The threat actors execute XSS attacks to leverage an unwitting third-party application to modify content on a webpage. 

Table 4. Execution 

Technique Title 

ID 

Use 

Command and Scripting Interpreter: PowerShell 

T1059.001

 

The threat actors typically download SoftEther installers onto victim devices from threat actor controlled infrastructure using PowerShell. 

Command and Scripting Interpreter: Unix Shell 

T1059.004

 

The threat actors use 
office-cli
, a Linux-based binary, to continuously target and access Microsoft Outlook 365 accounts. 
Office-cli
 automates exfiltration of mail content using configuration files, including account credentials. 

Command and Scripting Interpreter: Python 

T1059.006

 

The threat actors gain access to victim networks and cloud-based services primary through command-line utility tools based on exploit codes written in Python. 

Command and Scripting Interpreter: JavaScript
```

### Segment 4

```
Exchange Control Panel (ECP); 

Exchange Web Services (EWS); 

Offline Address Book (OAB); 

Outlook Web Access (OWA); 

Remote Procedure Call (RPC); 

Application Programming Interface (API); 

Messaging Application Programming Interface (MAPI); 

PowerShell; 

Autodiscover; and  

Microsoft-Server-ActiveSync. 

Network defenders should include these interfaces when defending against EBurst. 

Persistence 

To establish persistence, the threat actors install virtual private network (VPN) software clients on victim devices [

T1133

] to obfuscate command and control (C2) communications or other actions, further preventing victims from attributing malicious network activity. 

The threat actors typically download SoftEther installers onto victim devices from threat actor-controlled infrastructure using PowerShell or LOTL binaries for Windows Systems [

T1059.001

]. For Linux/Unix distributions, the threat actors download SoftEther installers via 
curl
 or 
wget
. For either operating system, the actors configure the SoftEther client to automatically reconnect on startup. They often name the installers 
conhost.exe
 or 
dllhost.exe
 to appear as common Windows executables [

T1036.003

]. Additionally, endpoint detection software is less likely to flag SoftEther because it is a legitimate VPN software. 

In some observed cases, the threat actors stored the SoftEther program directly on the server. Analysis of these servers revealed victim domains and subdomains that hosted the SoftEther connections: 

98aiblog[.]com; 

hmbcloud[.]com; 

hmbcloud[.]net; 

hmbiplc-01[.]com; 

iepl.node[.]cm;  

javacheck.ooguy[.]com; 

javaupdate.giize[.]com; 

sexytube0[.]com; and 

twimg.co[.]uk. 

The threat actors use SoftEther to maintain persistent remote access to victim devices to enable data exfiltration. The FBI observed the threat actors installing the client on the end-user’s system, which connected to the C2 server using one of the identified domains, subdomains, or the server’s IP address. The threat actors also accessed other targets, including cybersecurity websites, connected to these hubs. 

Collection and Exfiltration 

The FBI observed the threat actors downloading databases or manually pulling data from the victim emails and staging the exfiltration data with discreet file names to minimize detection of the MySQL email dump. Some of these names include: 

001.gif
; 

All_scanner_vXX.pl.gz
 (XX represents either a one- or two-digit number); 

Css.js
; 

Include.png
; 

M2k.js
; 

M2k_list.js
; and 

M2k_ui_adm.js
. 

Curlc4.txt 

The FBI observed that the threat actors created a bot using the PHP script Curlc4.txt to obtain emails from victims. The script is specifically designed to interface with the Microsoft EWS API, which allows the threat actors to access email and content items, such as calendars and contacts [

T1114.002

]. 

Based on observations, the script appears to be stand-alone rather than installed on a compromised device. The script uploaded emails to a remote server [

T1020

], obfuscating many of the directories and files it created, and changed the name of the child process to 
crypto
. 

The script downloaded the original file from https://upl.natcloudservice[.]com using IP address 
149.28.132[.]137
. The main C2 domain for the bot was natcloudservice[.]com, and the domain communicated with https://natcloudservice[.]com/ews and upl.natcloudservice[.]com/ews. Before exfiltration, the bot compressed emails. In some instances, the threat actor also used a password to encrypt emails using RC4 or AES-128-CBC [
```

### Segment 5

```
The threat actors typically download SoftEther installers onto victim devices from threat actor-controlled infrastructure using PowerShell or LOTL binaries for Windows Systems [

T1059.001

]. For Linux/Unix distributions, the threat actors download SoftEther installers via 
curl
 or 
wget
. For either operating system, the actors configure the SoftEther client to automatically reconnect on startup. They often name the installers 
conhost.exe
 or 
dllhost.exe
 to appear as common Windows executables [

T1036.003

]. Additionally, endpoint detection software is less likely to flag SoftEther because it is a legitimate VPN software. 

In some observed cases, the threat actors stored the SoftEther program directly on the server. Analysis of these servers revealed victim domains and subdomains that hosted the SoftEther connections: 

98aiblog[.]com; 

hmbcloud[.]com; 

hmbcloud[.]net; 

hmbiplc-01[.]com; 

iepl.node[.]cm;  

javacheck.ooguy[.]com; 

javaupdate.giize[.]com; 

sexytube0[.]com; and 

twimg.co[.]uk. 

The threat actors use SoftEther to maintain persistent remote access to victim devices to enable data exfiltration. The FBI observed the threat actors installing the client on the end-user’s system, which connected to the C2 server using one of the identified domains, subdomains, or the server’s IP address. The threat actors also accessed other targets, including cybersecurity websites, connected to these hubs. 

Collection and Exfiltration 

The FBI observed the threat actors downloading databases or manually pulling data from the victim emails and staging the exfiltration data with discreet file names to minimize detection of the MySQL email dump. Some of these names include: 

001.gif
; 

All_scanner_vXX.pl.gz
 (XX represents either a one- or two-digit number); 

Css.js
; 

Include.png
; 

M2k.js
; 

M2k_list.js
; and 

M2k_ui_adm.js
. 

Curlc4.txt 

The FBI observed that the threat actors created a bot using the PHP script Curlc4.txt to obtain emails from victims. The script is specifically designed to interface with the Microsoft EWS API, which allows the threat actors to access email and content items, such as calendars and contacts [

T1114.002

]. 

Based on observations, the script appears to be stand-alone rather than installed on a compromised device. The script uploaded emails to a remote server [

T1020

], obfuscating many of the directories and files it created, and changed the name of the child process to 
crypto
. 

The script downloaded the original file from https://upl.natcloudservice[.]com using IP address 
149.28.132[.]137
. The main C2 domain for the bot was natcloudservice[.]com, and the domain communicated with https://natcloudservice[.]com/ews and upl.natcloudservice[.]com/ews. Before exfiltration, the bot compressed emails. In some instances, the threat actor also used a password to encrypt emails using RC4 or AES-128-CBC [

T1560.003

]. 

The PHP script took up to two command-line arguments. The first argument appeared to be the root directory where the scripts execute. If the first argument was not supplied, then the script searched for a writeable directory [

T1074.001

] to use as its directory. The script searched the directories listed in 

Table 1

 until it found a writeable one. The script stored the second command-line argument in a variable saved to the targeted system. 

Table 1. Directories Searched by 

Curlc4
 

Directory to Search 

Subdirectories to Skip 

/ 

/bin, /boot, /dev, /etc, /run, /proc, /sys, /var, /tmp, /usr 

/home 

 

/var/www 

 

/usr 

 

/var/tmp 

 

The following is a list of unique strings found in the script:

$dir/storage/fm/.run;
```

### Segment 6

```
contains known files that the threat actors dropped onto victim systems and used to install unauthorized software, dump sensitive information, or enable other follow-on activity from within a victim’s network. 

Table 15. Potentially Dropped Files 

Name 

Category 

Hashes 

curlc4.txt 

Malware 

MD5: 
4f61b9ab907f351bb40b37b10f4974d0 

SHA-256: 
8b869a5edaff74ff18bca3658a519a19771e66d00ff7849af7a142dd6fc8da85 

DiagTrack.exe  

Malware 

MD5: 
6d57c42dee8bd7789969e2dd28671162 

SHA-256: 
804a53be802378a8ec4c94602fd3d6584e0d472d83148e8a42c731950fec415d 

live700_v1.exe 

Malware 

MD5: 
776807750280daad05348f931a33e4ef 

SHA-256: 
c4503db6ece93eddf4511e787607cb14606a1df9f526f1e39992497119437cec 

conhost.exe 

SoftEther 

MD5: 
a973c0ab904c1b74655a906b99b76850 

SHA-256: 
b1552703ff0035f197c22cdb3a514bb6aa45ec98de3ef5409faab0978f18c35e 

dllhost.exe 

SoftEther 

MD5: 
f62cbbbdf35c7790909c26c7c5fbce05 

SHA-256: 
8a592e22c51311d482272ec5aba0103c9cd0cfd78e5b5ba75dfa8f1c56926672 

dllhost.exe 

SoftEther 

MD5: 
a05cdf6afcbb107961307f59cbab5e4f 

SHA-256: 
86f1cfa6a2e0a8cb6fc1fbee28472308e6467932f8658a6a4885e29ed8c34a67 

b.exe 

Information dump 

MD5: 
7d5a182f70bed0e4fa2f8615aba070de 

SHA-256: 
e93244080a749b521f63476343ce3c81cc8c1b672fa0d9e67359aee37544c784 

dc.exe 

Information dump 

MD5: 
1bcaef76b2063f1b80b0fa0d277ec9c5 

SHA-256: 
9dc85f9569a15eaf51c7d34254767ea30dd67b2178cec4cc7125288b9544fe00 

secretsdump.exe 

Information dump 

MD5: 
4d33bfb75e27fefaa72526899604d557 

SHA-256: 
644decbc6ce8c52382f4755fa6fc2cb4d89a0e7ec0e574c11b398a6f2eed04b1 

secretsdump.py 

Information dump 

MD5: 
fc6e8ca41cf4f6100177352660e520b4 

SHA-256: 
67db57a1f957031b78f29aa91e2e87780eae3835290259eff846d8f14afb794b 

 

Appendix B: Observed Common Vulnerabilities and Exposures 

Table 16

 
displays successfully exploited common vulnerabilities and exposures (CVEs). The asterisk (*) indicates CVEs that were newly added to CISA’s 

Known Exploited Vulnerabilities (KEV) Catalog

. 

Table 16. Successfully Exploited CVEs 

CVE 

Vendor 

Product 

Versions Affected 

Vulnerability Type 

CVE-2014-6278

 [

Common Weakness Enumeration (CWE)-78: Improper Neutralization of Special Elements used in an OS Command (‘OS Command Injection’

)] 

GNU 

Bash 

Through 4.3 bash43-026 

Remote code execution 

CVE-2015-3306

* [

CWE-284: Improper Access Control

] 

ProFTPD 

Proftpd 

1.3.5 

Unauthorized read 

CVE-2015-5477

* [

CWE-19: Data Processing Errors

] 

ISC 

BIND 9.x 

Before 9.9.7-P2 and 9.10.x before 9.10.2-P3 

Denial of service 

CVE-2016-3081

* [

CWE-77: Improper Neutralization of Special Elements used in a Command (‘Command Injection’)

] 

Apache 

Struts 

2.3.19 to 2.3.20.2, 2.3.21 to 2.3.24.1, and 2.3.25 to 2.3.28 

Remote code execution 

CVE-2019-11510

 [

CWE-22: Improper Limitation of a Pathname to a Restricted Directory (‘Path Traversal’)

] 

Pulse Secure 

Pulse Connect Secure 

8.2 before 8.2R12.1, 8.3 before 8.3R7.1, and 9.0 before 9.0R3.4 

Unauthorized read 

CVE-2021-22205

 [

CWE-94: Improper Control of Generation of Code (‘Code Injection’)

] 

GitLab 

GitLab 

All versions starting from 11.9 

Remote code execution 

CVE-2021-3199

* [

CWE-22: Improper Limitation of a Pathname to a Restricted Directory (‘Path Traversal’)

] 

ONLYOFFICE 

DocumentServer 

5.1.5 through 5.6.2 

Unauthorized write 

CVE-2023-22894

* [

CWE-312: Cleartext Storage of Sensitive Information

] 

Strapi 

Strapi 

Up to 4.5.5 

Information disclosure 

 

      

  
      

  

      

        

          

  

This product is provided subject to this 
Notification
 and this 
Privacy & Use
```

### Segment 7

```
The FBI recovered an archived email database the threat actors used to target email accounts of victim organizations. The threat actors collect account credentials and exfiltrate victim email data from on-premise systems and cloud-based services. Observed victims of email data theft included government organizations, law enforcement agencies, healthcare systems, and religious institutions located in Southeast Asia. In some instances, the threat actors restricted access to the exfiltrated data to only IP addresses from Xiamen, China. 

Office-cli Program

The threat actors use a command-line utility 
office-cli
 [
T1059.004
] to continuously target and access Microsoft Outlook 365 email accounts to exfiltrate emails across different time periods. The threat actors occasionally update these accounts and swap them for the most recent accounts. The threat actors use 
office-cli
 to automate access and exfiltration of mail content using configuration files, such as 
client_id
, 
tenant_id
, and 
secret
.

The FBI observed the threat actors executing 
office-cli
 from the command line or by running it from a Bash script. In both instances, the threat actors place the JSON files required to access the mailboxes in the config directory. Additionally, 
office-cli
 saves data gathered from the victims in a subdirectory of the dump directory. The threat actors evade detection when using this program by using legitimate access methods.

The threat actors maintain a custom web application that provides third-party access to stolen email content. Users of this application can pass specific arguments in URLs to see email content for specific accounts.

Indicators of Compromise 

See 

Appendix A: Indicators of Compromise

 for a list of all observed indicators.

MITRE ATT&CK Tactics and Techniques

See 

Table 2

 to 

Table 9

 for all referenced threat actor tactics and techniques in this advisory. For assistance with mapping malicious cyber activity to the MITRE ATT&CK framework, see CISA and MITRE ATT&CK’s 
Best Practices for MITRE ATT&CK Mapping
 and CISA’s 
Decider Tool
.

Table 2. Reconnaissance 

Technique Title 

ID 

Use 

Active Scanning: Vulnerability Scanning 

T1595.002

 

The threat actors leverage several scanning tools to find vulnerabilities in networks and web-based applications. 

Table 3. Initial Access 

Technique Title 

ID 

Use 

Drive-by Compromise 

T1189

 

The threat actors execute XSS attacks to leverage an unwitting third-party application to modify content on a webpage. 

Table 4. Execution 

Technique Title 

ID 

Use 

Command and Scripting Interpreter: PowerShell 

T1059.001

 

The threat actors typically download SoftEther installers onto victim devices from threat actor controlled infrastructure using PowerShell. 

Command and Scripting Interpreter: Unix Shell 

T1059.004

 

The threat actors use 
office-cli
, a Linux-based binary, to continuously target and access Microsoft Outlook 365 accounts. 
Office-cli
 automates exfiltration of mail content using configuration files, including account credentials. 

Command and Scripting Interpreter: Python 

T1059.006

 

The threat actors gain access to victim networks and cloud-based services primary through command-line utility tools based on exploit codes written in Python. 

Command and Scripting Interpreter: JavaScript 

T1059.007

 

The threat actors use JavaScript to execute XSS attacks. 

Table 5. Persistence 

Technique Title  

ID 

Use 

External Remote Services 

T1133

 

The threat actors install VPN software clients on victim devices to establish persistence and obfuscate C2 communications. 

Table 6. Defense Evasion 

Technique Title  

ID 

Use 

Masquerading: Rename Legitimate Utilities 

T1036.003

 

The threat actors run executables with the same name of a known, legitimate Windows software and installers to evade detection. 

Table 7. Credential Access 

Technique Title
```

### Segment 8

```
The threat actors use EBurst, an open source Python-based tool, to target accounts in the Microsoft Office365 Cloud environment. The tool compromises email accounts on Microsoft Exchange servers using multiple interfaces for password spraying [

T1110.003

] and password guessing [

T1110.001

] against each supplied email address. Based on the open source EBurst 
ReadMe
 file, these interfaces include:

Exchange Control Panel (ECP); 

Exchange Web Services (EWS); 

Offline Address Book (OAB); 

Outlook Web Access (OWA); 

Remote Procedure Call (RPC); 

Application Programming Interface (API); 

Messaging Application Programming Interface (MAPI); 

PowerShell; 

Autodiscover; and  

Microsoft-Server-ActiveSync. 

Network defenders should include these interfaces when defending against EBurst. 

Persistence 

To establish persistence, the threat actors install virtual private network (VPN) software clients on victim devices [

T1133

] to obfuscate command and control (C2) communications or other actions, further preventing victims from attributing malicious network activity. 

The threat actors typically download SoftEther installers onto victim devices from threat actor-controlled infrastructure using PowerShell or LOTL binaries for Windows Systems [

T1059.001

]. For Linux/Unix distributions, the threat actors download SoftEther installers via 
curl
 or 
wget
. For either operating system, the actors configure the SoftEther client to automatically reconnect on startup. They often name the installers 
conhost.exe
 or 
dllhost.exe
 to appear as common Windows executables [

T1036.003

]. Additionally, endpoint detection software is less likely to flag SoftEther because it is a legitimate VPN software. 

In some observed cases, the threat actors stored the SoftEther program directly on the server. Analysis of these servers revealed victim domains and subdomains that hosted the SoftEther connections: 

98aiblog[.]com; 

hmbcloud[.]com; 

hmbcloud[.]net; 

hmbiplc-01[.]com; 

iepl.node[.]cm;  

javacheck.ooguy[.]com; 

javaupdate.giize[.]com; 

sexytube0[.]com; and 

twimg.co[.]uk. 

The threat actors use SoftEther to maintain persistent remote access to victim devices to enable data exfiltration. The FBI observed the threat actors installing the client on the end-user’s system, which connected to the C2 server using one of the identified domains, subdomains, or the server’s IP address. The threat actors also accessed other targets, including cybersecurity websites, connected to these hubs. 

Collection and Exfiltration 

The FBI observed the threat actors downloading databases or manually pulling data from the victim emails and staging the exfiltration data with discreet file names to minimize detection of the MySQL email dump. Some of these names include: 

001.gif
; 

All_scanner_vXX.pl.gz
 (XX represents either a one- or two-digit number); 

Css.js
; 

Include.png
; 

M2k.js
; 

M2k_list.js
; and 

M2k_ui_adm.js
. 

Curlc4.txt 

The FBI observed that the threat actors created a bot using the PHP script Curlc4.txt to obtain emails from victims. The script is specifically designed to interface with the Microsoft EWS API, which allows the threat actors to access email and content items, such as calendars and contacts [

T1114.002

]. 

Based on observations, the script appears to be stand-alone rather than installed on a compromised device. The script uploaded emails to a remote server [

T1020

], obfuscating many of the directories and files it created, and changed the name of the child process to 
crypto
. 

The script downloaded the original file from https://upl.natcloudservice[.]com using IP address 
149.28.132[.]137
. The main C2 domain for the bot was natcloudservice[.]com, and the domain communicated with https://natcloudservice[.]com/ews and upl.natcloudservice[.]com/ews. Before exfiltration, the bot compressed emails. In some instances, the threat actor also used a password to encrypt emails using RC4 or AES-128-CBC [
```

### Segment 9

```
5782ff2c835c88cc1ee521d2e8c523cfad73db3f9a29c93b40c4223f0338ade9 

gf.phtml 

MD5: 
5b5a2c7fa705d8b1eb04da5db900b0d7 

SHA-256: 
0e6fecb2d369b0eae63731616a3daada52036634885ab1b85b115af6bc5bcb86 

yaml-payload.jar 

MD5:
 655cd134976d3e80c521708aa8be418b 

SHA-256: 
36f3b7645609ef40444dbc68f01d26c543d67689eda4937272ea5cfa4df1b522 

 

Table 14

 contains known binaries and scripts from the threat actor’s repository of CNE tooling. The threat actors used these utilities to perform various scanning or computer intrusion tasks. 

 

Table 14. Leveraged Binaries and Scripts 

Name 

Category 

Hashes 

ksubdomain 

Enumeration 

MD5:
 dae8f50ea44225fae3ba1f160b42bfdc 

SHA-256: 
670fa10a2ddde21fd594c4fef86b554d864089ed2de7153b472e921c623403ae 

ksubdomain_linux 

Enumeration 

MD5: 
fdece34bc084f1e252aeae274650eb8d 

SHA-256: 
645f6f2667af01a94d04a9d7a71916a13d9426835d636b4ceee2e25ccb34e525 

oneforall.py 

Enumeration 

MD5:
 596b990b0b389d906a8f4384837c1878 

SHA-256: 
4d488f21269b18e37aaca93ac2a61707c9b611e506cdb3b287277746e94636b5 

subDomainsBrute.py 

Enumeration 

MD5: 
a73eca669fe80628dbbd2c7d9bb14c8f 

SHA-256: 
a14844e982f172d0f23910558c3f390a9d4c45dc32db825c2af7cf0ed8631db2 

office-cli 

Information dump 

MD5: 
be121e707f817aa9392c55af1e7ec2aa 

SHA-256: 
add7dd142e4f7e2873bc8f7b7fb6308063608e0b49a773dea93abad4047f1489 

JuicyPotato.exe 

Privilege escalation 

MD5: 
7ce68f0dd85355ba2897a68521167e56 

SHA-256: 
e7e727458f573dded05537baddac2867d2801db1c3c74410398d063dfd6f6575 

BBScan.py 

Scanning 

MD5: 
f82694de2f19e1bff333c27bb7eb7a56 

SHA-256: 
8e1b56ef51ba70aa4c4cfd4430820f20875b354588d5d723ba4d3940ea6c924b 

dirmap.py 

Scanning 

MD5: 
1933c314041415939331fce183939547 

SHA-256: 
46e59172c40c95d83c3a6f24f801fc2265653c8b575b66a726463e2a4eebd7f2 

dirsearch.py 

Scanning 

MD5: 
8829f6f1cc5fc0aab2f6e71bfd7dc53d 

SHA-256: 
752b14c6e6936991d51fcd5ebf40d303e657c2372893604f96044848ad9a5f24 

fscan.exe 

Scanning 

MD5: 
cf903e4a1629aa0582fd0363b5786676 

SHA-256: 
7b9efc7ef8957411cdd22582ce4bfb3a5f76d9c91cdb7e36bf85c9785a2480e9 

nbtscan.exe 

Scanning 

MD5: 
f01a9a2d1e31332ed36c1a4d2839f412 

SHA-256: 
c9d5dc956841e000bfd8762e2f0b48b66c79b79500e894b4efa7fb9ba17e4e9e 

nbtscan_linux 

Scanning 

MD5: 
ef713447f18f5b7ee16af4ac37ec4133 

SHA-256: 
2fbcb1995c458e5affd5fb8f1f979a08ddce21714a2e413aa3d5dc44f9f245fe 

PackerFuzzer.py  

Scanning 

MD5: 
8dcc4f9ccc6b6adf7eeeb3f51c95afad 

SHA-256: 
33790218d5871af646feef5be29e0596d4703a45ce675c1eb2ca00140b3a1bde 

ShuiZe.py 

Scanning 

MD5: 
b04375cca637f0702bf27feaff22a92d 

SHA-256: 
c7f86a4623db5c90273cea041d43207849c5c6b0060c370b2095f13871b1366d 

sqlmap.py 

Scanning 

MD5: 
bcacc7ca999980d26c186ef791242fb5 

SHA-256: 
2ecb51d7fa3bc3fa7ad7df64c6d0cd1f4ff2b37ed6839d3cff529fb08af49fb0 

wpscan 

Scanning 

MD5: 
1b8e29b6b7972fb124425aaa257f8f6d 

SHA-256: 
efb0437e6a6a0f07169952f1a8b734299ec9a8b1faadbed811fe017f2cf54976 

 

Table 15

 
contains known files that the threat actors dropped onto victim systems and used to install unauthorized software, dump sensitive information, or enable other follow-on activity from within a victim’s network. 

Table 15. Potentially Dropped Files 

Name 

Category 

Hashes 

curlc4.txt 

Malware 

MD5: 
4f61b9ab907f351bb40b37b10f4974d0 

SHA-256: 
8b869a5edaff74ff18bca3658a519a19771e66d00ff7849af7a142dd6fc8da85 

DiagTrack.exe  

Malware 

MD5: 
6d57c42dee8bd7789969e2dd28671162 

SHA-256: 
804a53be802378a8ec4c94602fd3d6584e0d472d83148e8a42c731950fec415d 

live700_v1.exe 

Malware 

MD5: 
776807750280daad05348f931a33e4ef
```
