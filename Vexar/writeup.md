<div align="center">
<h1>Vexar - Endpoint Forensics - Hard</h1>
</div>

## Scenario
Adversaries are increasingly exploiting legitimate remote-management utilities to socially engineer individuals looking for technical help online. After running into an issue on their PC, a livestreamer searched online forums for troubleshooting advice. Rather than getting genuine support, they fell victim to one of these social engineering schemes, leading to full endpoint compromise and data theft.

> **Artifact:** C disk as a logical folder (parsed using **Autopsy**)

After a quick inspection of the given artifact, here is a quick summary of the victim's machine (`NOVA`):

- **Operating System:** **Windows 10 Pro**

<div align="center">
  <img src="./Images/1.1.png" alt="Autopsy OS account summary showing Windows 10 Pro" width="100%"/>
</div>

- **Timezone:** **Turkey Standard Time** (`UTC+3`)

<div align="center">
  <img src="./Images/1.2.png" alt="Registry TimeZoneInformation key showing UTC+3 offset" width="100%"/>
</div>

- **User:** `M4rkD`

<div align="center">
  <img src="./Images/1.3.png" alt="Users directory showing M4rkD profile folder" width="100%"/>
</div>

- **Communication Account:** `m4rkd2026@outlook.com`

<div align="center">
  <img src="./Images/1.4.png" alt="SAM account details showing Outlook email address" width="100%"/>
</div>

<br>

## Question 1

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
The streamer was troubleshooting a problem with a specific game when they reached out for help. <b>Which game caused the issue that led them to seek support?</b>
</td>
</tr>
</table>

<br>

A regular user usually searches for assistance on the internet via a browser such as Chrome, Firefox, etc. I checked the victim's machine and found out that he only has one browser installed, which is **Microsoft Edge**.

I then checked for the victim's browsing history via the **History** artifact, located at `C:\Users\M4rkD\AppData\Local\Microsoft\Edge\User Data\Default\History`.

<div align="center">
  <img src="./Images/1.5.png" alt="Edge browser History showing searches for game login issues" width="100%"/>
</div>

It appeared that he had a problem while trying to log in for the game known as **Ludo Lounge**.

> Answer: Ludo Lounge

<br>

## Question 2

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
While troubleshooting the game issue, the streamer communicated with an individual on an online forum right before the intrusion. <b>What handle did the threat actor use on that platform?</b>
</td>
</tr>
</table>

<br>

Before seeking assistance via general browsing, the victim seemed to have interacted with a user on **Reddit** with the name `Shadow_Warden99`.

<div align="center">
  <img src="./Images/2.png" alt="Edge History showing Reddit profile visited prior to compromise" width="100%"/>
</div>

> Answer: Shadow_Warden99

<br>

## Question 3

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
The threat actor convinced the victim to launch a remote support utility to inspect the problem. <b>Which remote management application was opened, and what version was installed?</b>
</td>
</tr>
</table>

<br>

I first decided to parse event logs to inspect for any process creation related to remote control tools. **Sysmon** was not on this machine, so I went for `Security.evtx`. Filtering the `.evtx` with **Event ID `4688`**, no remote-control-related tool was found.

I then checked the **Prefetch** folder (`C:\Windows\Prefetch`) and got the answer (`QUICKASSIST.EXE`).

<div align="center">
  <img src="./Images/3.1.png" alt="Prefetch folder listing QUICKASSIST.EXE prefetch file" width="100%"/>
</div>

A quick search revealed that **Quick Assist** is a Microsoft remote support tool.

<div align="center">
  <img src="./Images/3.2.png" alt="Overview of Microsoft Quick Assist" width="100%"/>
</div>

Using **PECmd**, we can observe that the victim executed `QUICKASSIST.EXE` once at `2026-08-12 09:44:04` and the version of it is `2.0.41.0`.

<div align="center">
  <img src="./Images/3.3.png" alt="PECmd output for QUICKASSIST.EXE showing execution timestamp and version" width="100%"/>
</div>

> Answer: Quick Assist, 2.0.41.0

<br>

## Question 4

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Determine the execution time of the remote support application. <b>At what UTC timestamp did the victim launch the tool?</b>
</td>
</tr>
</table>

<br>

As we found out in the previous question from parsing `QUICKASSIST.EXE`'s **Prefetch** file with **PECmd**, the victim ran **Quick Assist** once at `2026-08-12 09:44:04` UTC.

> Answer: 2026-08-12 09:44:04

<br>

## Question 5

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
After launching the utility, the victim typed in a session code provided by the attacker to start screen sharing. <b>When did the victim first submit the session code (UTC)?</b>
</td>
</tr>
</table>

<br>

A quick search revealed the location of **Quick Assist**'s artifacts (`%LOCALAPPDATA%\Temp\RemoteHelp\EBWebView`).

<div align="center">
  <img src="./Images/5.1.png" alt="DFIR artifact locations for Microsoft Quick Assist WebView2" width="100%"/>
</div>

This application also uses a **SQLite** database (`History`) to store browsing/navigation activity similar to Chrome, Edge, etc.

<div align="center">
  <img src="./Images/5.2.png" alt="Documentation explaining Quick Assist History database and screenshare URL" width="100%"/>
</div>

**Quick Assist** redirects users to `/screenshare` right after they enter the session code, so the timestamp when they entered the code corresponds to the `/screenshare` visit.

<div align="center">
  <img src="./Images/5.3.png" alt="Quick Assist History database showing screenshare WebKit timestamp" width="100%"/>
</div>

Converting the timestamp (`13427891107442992`) from **Chrome/WebKit** format to UTC gives us `2026-08-12 09:45:07`.

> Answer: 2026-08-12 09:45:07

<br>

## Question 6

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Recover the pairing code used to start the session. <b>Which 6-character session code did the victim enter?</b>
</td>
</tr>
</table>

<br>

After checking the `History` database, I looked further into the rest of **Quick Assist**'s **WebView2** artifacts under `C:\Users\M4rkD\AppData\Local\Temp\RemoteHelp\EBWebView\Default\`.

<div align="center">
  <img src="./Images/6.png" alt="LevelDB log showing QA_SESSIONDATA JSON with sk field" width="100%"/>
</div>

Checking the `Local Storage\leveldb\000003.log` file, we can see a `QA_SESSIONDATA_<uuid>` entry containing a JSON object with details about the session.

Inside that JSON, there is an `"sk"` field (which stands for **session key**) with the value `"m4xp9t_84152290"`. The prefix before the underscore is the 6-character **Quick Assist** session code entered by the victim, followed by an internal session ID (`84152290`). Therefore, the session code is `M4XP9T` (`m4xp9t`).

> Answer: M4XP9T

<br>

## Question 7

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Inspect the session authentication token stored locally. <b>What Resource Instance Identity (RID) hosted the support session?</b>
</td>
</tr>
</table>

<br>

Back to the same `QA_SESSIONDATA_<uuid>` JSON inside `Local Storage\leveldb\000003.log`, there is also a `"token"` field which is a **JWT** (`header.payload.signature`).

<div align="center">
  <img src="./Images/7.png" alt="LevelDB log highlighting QA_SESSIONDATA JSON containing the session JWT" width="100%"/>
</div>

Base64-decoding the payload section of the JWT gives us the session claims, including the `"resourceId"` field which reveals the RID: `e8a2f190-7b31-4c4e-9d12-3ab84cd71ef2`.

> Answer: e8a2f190-7b31-4c4e-9d12-3ab84cd71ef2

<br>

## Question 8

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Once interactive access was established, the attacker deployed a persistent remote-access tool for unattended control. <b>What is the software name and version number?</b>
</td>
</tr>
</table>

<br>

About 8 minutes into the remote session (`Remote Utilities` folder created at `09:53:43` vs. screenshare started at `09:45:07`), the attacker had **Remote Utilities** installed (`C:\ProgramData\Remote Utilities`).

<div align="center">
  <img src="./Images/8.1.png" alt="MFT records showing Remote Utilities directory and install.log created" width="100%"/>
</div>

**Remote Utilities** is a remote desktop and IT management tool that lets users view, control, and administer computers over LAN, the internet, or a self-hosted server.

The version was found in the **`SOFTWARE`** registry hive to be `7.9.1.0`.

<div align="center">
  <img src="./Images/8.2.png" alt="Registry SOFTWARE hive showing Remote Utilities - Host version" width="100%"/>
</div>

> Answer: Remote Utilities, 7.9.1.0

<br>

## Question 9

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
After installing persistence, the attacker disconnected from Quick Assist without fixing the game. <b>At what UTC timestamp did the initial remote support session terminate?</b>
</td>
</tr>
</table>

<br>

Back to **Quick Assist**'s `History` database, the established session ended at the `/status/endednoreconnect` entry (`13427891816211301`), which converts from **Chrome/WebKit** timestamp to `2026-08-12 09:56:56` UTC.

<div align="center">
  <img src="./Images/9.png" alt="Quick Assist History database highlighting endednoreconnect timestamp" width="100%"/>
</div>

> Answer: 2026-08-12 09:56:56

<br>

## Question 10

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Later, the threat actor reconnected via the persistent remote-access service. <b>From which source IP address did the attacker connect?</b>
</td>
</tr>
</table>

<br>

A quick Google search revealed the location for **Remote Utilities**' logs (`C:\ProgramData\Remote Utilities\Logs`).

<div align="center">
  <img src="./Images/10.1.png" alt="Search results showing Remote Utilities Host connection log location" width="100%"/>
</div>

After examining the log recorded on August 12, 2026 (`rut_log_2026-08.html`), we can observe that the attacker established a connection to the victim's machine at `11:32:34` UTC and ended at `11:36:05` UTC, which was roughly 4 minutes. The attacker's IP address was `198.51.100.44`.

<div align="center">
  <img src="./Images/10.2.png" alt="Remote Utilities host log showing attacker IP and session timestamps" width="100%"/>
</div>

> Answer: 198.51.100.44

<br>

## Question 11

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
During the follow-up session, the attacker transferred an archive to the compromised host. <b>What is the full path and filename of the dropped archive?</b>
</td>
</tr>
</table>

<br>

A deeper examination of the **Remote Utilities** log (`rut_log_2026-08.html`) revealed that the attacker transferred and dropped `RiotLauncher.7z` onto the victim machine at `C:\Users\M4rkD\Downloads\RiotLauncher.7z`.

<div align="center">
  <img src="./Images/11.png" alt="Remote Utilities FTP activity log showing received archive path" width="100%"/>
</div>

> Answer: C:\Users\M4rkD\Downloads\RiotLauncher.7z

<br>

## Question 12

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
To maintain stealth and deploy additional tooling, the attacker abused a signed Windows binary via DLL sideloading. <b>Which legitimate executable was abused?</b>
</td>
</tr>
</table>

<br>

Since there is no **Sysmon** event log, I parsed `Security.evtx` and filtered for any suspicious binary execution, but unfortunately there was none.

<div align="center">
  <img src="./Images/12.1.png" alt="Security.evtx process creation logs" width="100%"/>
</div>

The **USN Journal** (`$J`) strangely only recorded events from `08-13-2026` onward, so I had to check the **`$MFT`** (**Master File Table**) for clues.

<div align="center">
  <img src="./Images/12.2.png" alt="MFT entries showing mpextms.exe and sideloaded DLLs in non-standard folder" width="100%"/>
</div>

During the remote session, the attacker added a **Windows Defender** exclusion (**Event ID `5007`** on `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\M4rkD\AppData\Local\HostServices`) for `C:\Users\M4rkD\AppData\Local\HostServices`, then dropped and executed `mpextms.exe` along with `EndpointDlp.dll`, `orig_version.dll`, and `version.dll`.

<div align="center">
  <img src="./Images/12.3.png" alt="Windows Defender Event ID 5007 showing exclusion added for HostServices folder" width="100%"/>
</div>

`mpextms.exe` is a legitimate, digitally signed **Microsoft Defender** executable (Native Message Host for the Microsoft Defender Browser Extension). Attackers usually abuse it via **DLL sideloading** to evade security detection.

Legitimate instances run from `C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\`, whereas the one on the victim's machine ran from an abnormal file path (`C:\Users\M4rkD\AppData\Local\HostServices\mpextms.exe`).

Research on this matter revealed that this matches a malware campaign technique that abuses the legitimate Microsoft binary `MpExtMs.exe` for DLL side-loading to deploy stealthy backdoors—such as **Vexar** (also tracked as **VXRBackdoor**)—as a foothold for ransomware operations.

<div align="center">
  <img src="./Images/12.4.png" alt="Threat intelligence report detailing MpExtMs.exe and EndpointDlp.dll sideloading" width="100%"/>
</div>

> Answer: mpextms.exe

<br>

## Question 13

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
Identify the malicious stager/backdoor DLL dropped alongside the abused binary. <b>What is the full path and filename of the C2 backdoor file?</b>
</td>
</tr>
</table>

<br>

As we can tell from the threat intelligence post and the evidence from the **`$MFT`** in the previous question, `mpextms.exe` was paired with an unsigned `EndpointDlp.dll` stager.

Comparing `EndpointDlp.dll` with the legitimate `endpointdlp.dll` on the system (`1,566,112` / `1,189,248` bytes), the one inside `C:\Users\M4rkD\AppData\Local\HostServices` is only `9,216` bytes.

> Answer: C:\Users\M4rkD\AppData\Local\HostServices\EndpointDlp.dll

<br>

## Question 14

<table>
<tr>
<td style="background-color:#fff8dc; border-left: 5px solid #f5c518; padding: 12px 16px;">
After deploying the backdoor, the adversary compressed sensitive files into an archive before transferring it out of the environment. <b>What is the full path and filename of the staged exfiltration archive?</b>
</td>
</tr>
</table>

<br>

Approximately 24 minutes after `RiotLauncher.7z` was dropped (`11:34:17` UTC), inspecting **`Microsoft-Windows-PowerShell%4Operational.evtx`** (**Event ID `4103`**, Pipeline Execution Details) at `2026-08-12 11:58:08` UTC shows `powershell.exe` invoking `Microsoft.PowerShell.Archive.psm1` (`C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Archive\Microsoft.PowerShell.Archive.psm1`) and loading `System.IO.Compression` via `Add-Type`.

`Microsoft.PowerShell.Archive.psm1` is the core PowerShell script module for built-in archive cmdlets (`Compress-Archive` / `Expand-Archive`) used to create and extract `.zip` archives—making it a straightforward built-in mechanism for staging data prior to exfiltration.

<div align="center">
  <img src="./Images/14.1.png" alt="PowerShell Operational Event ID 4103 showing Microsoft.PowerShell.Archive.psm1 execution" width="100%"/>
</div>

Roughly one minute later, at `2026-08-12 11:59:12` UTC, the **`$MFT`** and **Prefetch** directory (`C:\Windows\Prefetch\CURL.EXE-669CD8D3.pf`) record the execution of `curl.exe`.

<div align="center">
  <img src="./Images/14.2.png" alt="MFT and Prefetch timeline showing CURL.EXE-669CD8D3.pf modified at 11:59:12 UTC" width="100%"/>
</div>

Parsing `CURL.EXE-669CD8D3.pf` with **PECmd** confirms a `curl.exe` execution at `2026-08-12 11:59:12` UTC and shows `C:\Users\M4rkD\AppData\Local\Temp\K9LM2P.ZIP` in the list of referenced files—confirming the adversary archived the targeted data into a `.zip` file in the user's temporary folder before using `curl.exe` to upload it externally.

<div align="center">
  <img src="./Images/14.3.png" alt="PECmd output for CURL.EXE prefetch referencing staged ZIP archive in Temp directory" width="100%"/>
</div>

> Answer: C:\Users\M4rkD\AppData\Local\Temp\K9LM2P.ZIP
