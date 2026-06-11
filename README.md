# Suspicious-Parent-Child-Relationship-2
A suspicious process with an uncommon parent-child relationship was detected in your environment.<br>
NOTE: The alert is real and it generated from a reliable source (Tryhackme)

**ALERT**
* datasource: sysmon
* timestamp: 06/11/2026 21:48:18.058
* event.code:1
* host.name: win-3451
* process.name: taskhostw.exe
* process.pid: 3585
* process.parent.pid: 3653
* process.parent.name: svchost.exe
* process.command_line: taskhostw.exe KEYROAMING
* process.working_directory: C:\Windows\system32\
* event.action: Process Create (rule: ProcessCreate)

  **STEP 1 CONFIRM WETHER THE ALERT IN SPLUNK. I RAN:** <BR>
  index=main taskhostw.exe
  <img width="761" height="237" alt="image" src="https://github.com/user-attachments/assets/a0ab25f2-071b-459e-bd13-35da1874d57f" />
<img width="752" height="247" alt="image" src="https://github.com/user-attachments/assets/a6ea2221-575c-459e-a792-0294b5ae29d1" />
<img width="727" height="235" alt="image" src="https://github.com/user-attachments/assets/13cb7ba8-2af0-4eae-be11-0c73661abde2" />
<img width="742" height="242" alt="image" src="https://github.com/user-attachments/assets/3153a412-ab79-4400-a759-ec57f700c790" />
<img width="760" height="266" alt="image" src="https://github.com/user-attachments/assets/620b6678-4c3f-469e-83db-37acbd9e9a59" />
  **(1)** This means host:win-3451 process.parent.name=svchost.exe spawned process.name:taskhostw.exe using a normal windows command_line:taskhostw.exe KEYROAMING in normal working windows directory:C:\Windows\system32\ At 2026-06-11 20:48:05.058.
  
  After a shortwhile, same host-3451 same process.parent.name spawned same process.name using same nornal windows command_line in same windows directory at 2026-06-11 20:55:27.058	win-3451
  
These is a normal window credential management activity

**(2)** At 2026-06-11 21:11:54.058 host:win-3456   process.parent.name=svchost.exe spawned process.name:taskhostw.exe using a normal windows command_line:taskhostw.exe NGCKeyPregen in normal working windows directory:C:\Windows\system32\<br> This is a Next Generation Credentials (NGC): Normal.

**(3)** At 2026-06-11 21:12:56.058	host:win-3460  process.parent.name=svchost.exe spawned process.name:taskhostw.exe using a normal windows command_line:taskhostw.exe KEYROAMING in normal working windows directory:C:\Windows\system32\ 

Window credential activity. Normal.

**(4)** 2026-06-11 21:16:06.058	win-3451 process.parent.name=svchost.exe spawned process.name:taskhostw.exe using a normal windows command_line:taskhostw.exe KEYROAMING in normal working windows directory:C:\Windows\system32\ 

Window credential activity. Normal.

The above events indicated that window likely executed KEYROAMING. Windows uses this for Roaming user credentials <br>
Certificate/key synchronization <br>
Enterprise identity management <br>
Windows Hello / identity subsystem support. <br>
NORMAL.

Also NGCKeyPregen execution. Windows also uses Next Generation Credentials (NGC) for: <br>
Windows Hello PIN / biometric authentication <br>
Pre-generation of cryptographic keys <br>
Identity provisioning for users/devices <br>
NORMAL.

**STEP 2 What happened after TrustedInstaller.exe started?**<BR>
index=main taskhostw.exe <br>
| table _time host.name process.command_line process.name process.parent.name process.working_directory 
<img width="960" height="310" alt="image" src="https://github.com/user-attachments/assets/172992f6-2173-4d6b-8b91-175abd92cfea" />
The above image indicated that after taskhostw.exe was started, process.command_line executed taskhostw.exe KEYROAMING which is for Roaming user credentials <br>
Certificate/key synchronization <br>
Enterprise identity management <br>
Windows Hello / identity subsystem support. <br>

and taskhostw.exe NGCKeyPregen which are for Windows Hello PIN / biometric authentication <br>
Pre-generation of cryptographic keys <br>
Identity provisioning for users/devices.

**STEP 3 TRIAGE DECISION** <BR>
These executions map directly to Windows credential and identity management services:

NGCKeyPregen → Windows Hello / Next Generation Credentials key generation <br>
KEYROAMING → Credential/key synchronization for user or enterprise identity

This is standard behavior triggered by:

User logon <br>
Windows Hello setup/refresh <br>
Domain/Entra ID authentication processes <br>
Scheduled system identity tasks

Final Classification: BENIGN (False Positive / Expected OS Behavior)

**Recommended Action** <br>
Close alert as Benign <br>
Optionally whitelist if repeatedly generating noise

Continue monitoring for: <br>
Non-System32 execution paths <br>
Unexpected child process spawning
