## 1. CoinMiner – Execution Chain & Process Masquerading (Windows Update Helper → tor.exe → conhost.exe)

Dynamic process tree inspection in Process Hacker reveals the CoinMiner sample, PID 5204) masquerading under the legitimate-sounding description Windows Update Helper. Upon execution, the parent binary establishes a multi-stage child process chain by spawning a masqueraded tor.exe instance (PID 8092), which subsequently triggers conhost.exe (PID 2684) to manage console-based execution without visible user prompts.

### Key Observations:

**Multi-Stage Process Hierarchy**:

**Parent Payload: (PID 5204) — disguised with the description Windows Update Helper and holding ~260.55 MB of private memory**
**Child Process: tor.exe (PID 8092) — masqueraded Tor/proxy or miner sub-process exhibiting active network I/O (16 B/s)**
**Grandchild Process: conhost.exe (PID 2684) — Windows Console Window Host spawned beneath tor.exe**

### Why This Matters:

**Metadata Masquerading Detection: Comparing the Windows Update Helper description against the user-level execution context and hash-named executable exposes obvious social engineering and process masquerading.**
**Anomalous conhost.exe Lineage: While conhost.exe is a legitimate Windows binary, seeing it spawned beneath a user-mode tor.exe child process is a strong behavioral indicator of hidden CLI worker or mining/proxy execution.**
**Memory & Network Triage: The parent process's elevated memory footprint (~260 MB) paired with tor.exe network activity signals payload staging or Tor-routed mining pool communication**

### Visual Reference:

![coinminer_process_tree_execution](images/coinminer_process_tree_execution_chain.jpeg)


## 2. CoinMiner – C2 / Relay Connection Pattern, Loopback Routing & Traffic Evasion (tor.exe & Parent Binary)

Dynamic network monitoring in FakeNet-NG (Diverter and HTTPListener443) captures outbound connection attempts from tor.exe (PID 8092) and its parent binary 90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68.exe (PID 5204), showing repeated local loopback (127.0.0.1) activity alongside external IP connections on ports 443, 3333, and 9001. Routing traffic through local loopback ports and external endpoints helps obscure direct C2/mining-pool communication and blends malicious traffic with legitimate-looking protocol patterns.

### Key Observations:

**External Target IPs & Ports**:

**tor.exe (PID 8092) requests outbound TCP connections to 92.159.35.234:443, 144.91.113.194:443, and 134.130.172.229:9001 (port 9001 is commonly associated with Tor relay/ORPort traffic, while port 443 mimics standard encrypted web/TLS traffic).**
**Parent process 90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68.exe (PID 5204) requests TCP 192.0.2.123:3333 (port 3333 is frequently seen in Stratum/cryptocurrency mining pool configurations).**

**Local Loopback (127.0.0.1) SOCKS / Proxy Chaining:**

**Repeated requests between tor.exe (PID 8092) and the parent executable (PID 5204) hit 127.0.0.1:9050 (standard Tor SOCKS proxy port) alongside ephemeral local ports (57869, 57904, 57905), indicating local proxy/tunneling setup or inter-process relay communication.**

### Why This Matters:

**Traffic Evasion & Anonymization: Chaining connections through 127.0.0.1:9050, using port 443 / 9001 relays, and pairing activity with a Windows Update persona makes it harder for simple network filters to spot raw mining pool or C2 traffic.**
**Mining & Proxy Correlation: Observing port 3333 (Stratum-style port) alongside 127.0.0.1:9050 and 9001 links the tor.exe child process directly to masked mining or proxied C2/pool communications**
**Host-to-Network Attribution: Correlating PID 5204 (Windows Update Helper) and PID 8092 (tor.exe) in FakeNet-NG isolates the exact processes driving loopback forwarding and external socket requests**

### Visual Reference:

![coinminer_fakenet_loopback_c2](images/coinminer_fakenet_loopback_c2_connections.jpeg)


## 3. CoinMiner – Monero Mining Pool (pool.supportxmr.com), svchost.exe DNS & Stratum Login Payload

Dynamic network capture in FakeNet-NG (DNS Server, Diverter, and RawTCPListener) confirms active Monero mining pool communication alongside svchost.exe DNS lookups and a Stratum login JSON payload containing the attacker's wallet address. Rather than a generic decoy check-in, the captured traffic directly shows domain resolution for pool.supportxmr.com, a TCP connection attempt on mining port 3333, and a JSON-RPC login frame carrying the threat actor's Monero address (48zXtpBsS...).

### Key Observations:

**Monero Pool Resolution & Stratum Port 3333**:

**svchost.exe (PID 2304) issues repeated DNS A queries for pool.supportxmr.com (a well-known Monero mining pool), followed by 90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68.exe (PID 5204) requesting TCP 192.0.2.123:3333 (standard Stratum mining port).**

**Stratum login Payload & Attacker Wallet in Hex/ASCII Dump**:

**RawTCPListener captures the outbound JSON-RPC payload {"method":"login","params":{"login":"48zXtpBsSUhGaUUtoQ2... (beginning with 48zXtpBsS, matching standard Monero address format), authenticating the miner worker toward the pool with the attacker's payout address.**

**Additional HTTP & DNS Telemetry**:

**HTTPListener443 records binary/telemetry-like POST data saved to http_20261215_124410.txt, while svchost.exe (PID 2304) also resolves dns.msftncsi.com (UDP 192.168.155.128:53).**

### Why This Matters:

**Definitive Cryptojacking / CoinMiner Attribution: Capturing pool.supportxmr.com, port 3333, and a Stratum {"method":"login",...} payload with a Monero wallet string provides concrete proof of cryptomining activity and direct attribution to the attacker's payout wallet.**
**Cross-Process Correlation (svchost.exe vs. Payload): Observing DNS lookups for pool.supportxmr.com through svchost.exe (PID 2304) while the main sample (PID 5204) initiates the TCP :3333 Stratum session highlights how host service resolution and miner sockets interact during execution.**
**Actionable IOC & Detection Value: The mining pool domain (pool.supportxmr.com), port 3333 Stratum handshake ("method":"login"), and extracted wallet string serve as high-confidence indicators for blocking mining traffic and hunting related campaigns.**

### Visual Reference:

![coinminer_fakenet_monero_pool_stratum](images/coinminer_fakenet_monero_pool_stratum_login.jpeg)


## 4. CoinMiner – conhost.exe Memory Strings (NtUserRemoteConnect, Session & Input/Hook APIs)

Dynamic memory string inspection of conhost.exe (PID 2684)—spawned beneath the masqueraded tor.exe child process—in Process Hacker surfaces exported/resolved Windows win32u.dll / user32.dll NtUser* function names related to remote session handling, display/screen updates, hotkeys, raw input, and UI hooks. While many of these NtUser* routines belong to standard Windows GUI/console/session libraries mapped into the process address space, strings such as NtUserRemoteConnect, NtUserRegisterSessionPort, NtUserRemoteRedrawScreen, and NtUserRegisterHotKey stand out during triage when evaluating whether the process chain touches remote-session or monitoring capabilities.

### Key Observations:

**Remote Session & Screen/Display APIs (conhost.exe, PID 2684)**:

**NtUserRemoteConnect**, **NtUserRemoteRedrawRectangle**, **NtUserRemoteRedrawScreen**, and **NtUserRemoteStopScreenUpdates** – Windows session/remote-display NtUser* routines
**NtUserRegisterSessionPort** and **NtUserRegisterServicesProcess** – session port and service-process registration routines

**Input, Hotkey & Hook-Related APIs**:

**NtUserRegisterHotKey, NtUserRegisterRawInputDevices, NtUserRegisterPointerDeviceNotific..., NtUserRegisterTouchPadCapable, NtUserRegisterUserApiHook, and NtUserRemoveInjectionDevice – input registration, hotkey, and device/API hook routines**

### Why This Matters:

**Remote Session, Screen & Input Monitoring Indicators**: APIs such as NtUserRemoteConnect, NtUserRemoteRedrawScreen, and NtUserRegisterSessionPort align with remote-session establishment and screen-update handling, while NtUserRegisterHotKey, NtUserRegisterRawInputDevices, and NtUserRegisterUserApiHook reflect keyboard/hotkey monitoring, raw input capture, and UI/API hooking capabilities inside the conhost.exe (PID 2684) process spawned beneath

### Visual Reference:

![coinminer_conhost_ntuser_remote_memory](images/coinminer_conhost_ntuser_remote_memory_strings.jpeg)


## 5. CoinMiner – conhost.exe Memory Strings (Clipboard, Session State, DWM & Window Enumeration APIs)

Dynamic memory string inspection of conhost.exe (PID 2684)—spawned beneath the masqueraded tor.exe child process—in Process Hacker surfaces Windows API names tied to clipboard operations, session state, window/desktop enumeration, and Desktop Window Manager (DWM) routines. While many of these functions are standard exports from user32.dll and dwmapi.dll mapped into the process address space, calls such as EmptyClipboard, EnumClipboardFormats, DwmGetRemoteSessionOcclusionState, and EnumDesktopWindows highlight capabilities often associated with remote access trojans (RATs) or monitoring/collection behavior.

### Key Observations:

**Clipboard & Remote Session State APIs (conhost.exe, PID 2684)**:

**EmptyClipboard and EnumClipboardFormats** – routines related to inspecting or clearing/modifying clipboard contents
**DwmGetRemoteSessionOcclusionEvent** and **DwmGetRemoteSessionOcclusionState** – DWM functions querying remote-session visibility or occlusion state

**Window, Desktop & Rendering APIs**:

**EnumChildWindows**, **EnumDesktopWindows**,**EnumDesktopsA**, and **EnumDesktopsW** – APIs used to enumerate windows and desktop objects
**DwmLockScreenUpdates**, **DwmKernelShutdown**, **DwmKernelStartup**, **EditWndProc**, **EnableWindow,** and DrawTextExW – screen-update locking, window message handling, and text/UI drawing routines

### Why This Matters:

**Parallels with RAT & Surveillance Capabilities: Window and desktop enumeration (EnumDesktopWindows, EnumChildWindows), clipboard access (EnumClipboardFormats, EmptyClipboard), and session/screen state queries (DwmGetRemoteSessionOcclusionState, DwmLockScreenUpdates) are API groups frequently scrutinized when evaluating RAT-like or monitoring behavior**
**Hybrid RAT & Surveillance Footprint**: Inside conhost.exe (PID 2684), routines like EnumDesktopWindows and EnumChildWindows reflect desktop/window reconnaissance, EmptyClipboard and EnumClipboardFormats point to clipboard inspection or clearing, and DwmGetRemoteSessionOcclusionState / DwmLockScreenUpdates map to remote-session visibility checks and screen-update locking—reinforcing the CoinMiner's hybrid RAT-style surveillance profile beneath tor.exe (PID 8092).**

### Visual Reference:

![coinminer_conhost_clipboard_dwm_memory](images/coinminer_conhost_clipboard_dwm_memory_strings.jpeg)


## 6. CoinMiner – conhost.exe Memory Strings (Clipboard Hijacking / Clipper & Input/Window Inspection APIs)

Dynamic memory string inspection of conhost.exe (PID 2684)—spawned beneath the masqueraded tor.exe process—surfaces a concentrated set of clipboard-access and clipboard-monitoring API names (GetClipboardData, GetClipboardAccessToken, GetClipboardSequenceNumber, GetClipboardViewer) alongside cursor, input-source, and window/desktop inspection routines. In cryptomining malware families, this exact clipboard API cluster aligns with clipper / clipboard hijacking and credential-theft mechanics—continuously monitoring clipboard changes to read copied cryptocurrency wallet addresses or sensitive strings and replace or exfiltrate them.

### Key Observations:

**Clipboard Theft & Monitoring APIs (conhost.exe, PID 2684):**

**GetClipboardData and GetClipboardAccessToken – routines used to obtain clipboard access permissions and read raw copied data (such as cryptocurrency wallet addresses or passwords) from the Windows clipboard**
**GetClipboardSequenceNumber and GetClipboardViewer – polling and viewer-chain APIs used to detect whenever the user copies new content to the clipboard**
**GetClipboardFormatNameA, GetClipboardFormatNameW, and GetClipboardOwner – functions for identifying clipboard data formats and the owning window/process**

**Input, Cursor & Window/Desktop Reconnaissance APIs**:

**GetCurrentInputMessageSource, GetCursorInfo, GetCursorPos, GetCursorFrameInfo, and GetClipCursor – input-source and cursor-state tracking routines**
**GetDesktopID, GetDesktopWindow, GetClassNameA, GetClassNameW, GetDlgItemTextA, and GetClientRect – APIs for enumerating active desktop/window classes and extracting dialog control text**

### Why This Matters:

**Clipper & Credential-Theft Workflow**: Combining GetClipboardSequenceNumber / GetClipboardViewer (change detection) with GetClipboardAccessToken and GetClipboardData (content extraction) reflects the core operational loop of a clipboard hijacker (clipper) or infostealer targeting copied crypto wallets and credentials.
**Context-Aware Monitoring**: Pairing clipboard inspection with GetClassNameW, GetDlgItemTextA, and GetCurrentInputMessageSource enables context checks on active windows and user input during sensitive copy-paste actions
**Correlating Native Exports with Runtime Execution**: Because these names originate from user32.dll inside conhost.exe (PID 2684), verifying active API calls, hooks, or injected threads confirms whether the CoinMiner sample actively invokes clipper logic at runtime

### Visual Reference:

![coinminer_conhost_clipboard_clipper](images/coinminer_conhost_clipboard_clipper_memory_strings.jpeg)


### Conclusion

Dynamic process, network, and memory analysis of the CoinMiner sample (90bbb476eadf0edb28f7..., PID 5204) shows a hybrid cryptomining threat that pairs Windows Update Helper masquerading, multi-stage execution (parent → tor.exe → conhost.exe), and loopback/Tor-style C2 traffic obfuscation with active Monero pool mining (pool.supportxmr.com on port 3333) and RAT/clipper-like memory indicators inside conhost.exe

### Summary of Findings

**Execution Chain & Masquerading**: Runs under a user account disguised as Windows Update Helper (PID 5204) and spawns a tor.exe child (PID 8092) followed by conhost.exe (PID 2684).**
**C2 & Traffic Obfuscation**: Uses local loopback (127.0.0.1:9050 and ephemeral ports) alongside external connections (92.159.35.234:443, 144.91.113.194:443, 134.130.172.229:9001) and Windows Update HTTP context to mask C2/relay and pool traffic
**Monero Pool & Wallet Attribution**: Resolves pool.supportxmr.com via svchost.exe (PID 2304), connects on Stratum port 3333, and transmits a login payload containing the attacker's Monero address (48zXtpBsS...).
**Hybrid RAT & Clipper Indicators in conhost.exe**: Memory strings in conhost.exe (PID 2684) expose remote-session/DWM/window APIs (NtUserRemoteConnect, NtUserRegisterSessionPort, DwmGetRemoteSessionOcclusionState, EnumDesktopWindows) alongside clipboard monitoring/access APIs (GetClipboardData, GetClipboardAccessToken, GetClipboardSequenceNumber, GetClipboardViewer), pointing to potential RAT and clipper capabilities alongside mining.

### Overall Assessment

This sample operates as a hybrid CoinMiner rather than a simple standalone miner, combining Tor/loopback traffic evasion and direct Monero mining on pool.supportxmr.com with memory-resident API indicators associated with remote-session monitoring and clipboard hijacking (clipper) behavior. Correlating network captures, process lineage, and active runtime hooks/file-system behavior remains essential to confirm how each secondary capability is invoked during execution.

The analyzed CoinMiner sample is available on MalwareBazaar for those who wish to conduct their own analysis:

[CoinMiner Sample on MalwareBazaar](https://bazaar.abuse.ch/sample/90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68)

**Tools Used:** "FakeNet-NG" , "Process Hacker" , "Process Monitor"
