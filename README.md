# lsof for Windows

A C# (.NET 8) work-alike of the Unix `lsof` command: lists the files, directories,
pipes, devices, loaded modules and TCP/UDP endpoints that each Windows process has open.

(C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

## Build

Requires the .NET 8 SDK.

```bat
build.bat          :: dist\lsof.exe, needs the .NET 8 runtime installed
build.bat self     :: dist\lsof.exe, self-contained (no runtime needed)
```

Or just `dotnet run -- -i :443` while developing.

Run it from an **elevated (Administrator) prompt**. Without elevation it still works,
but only shows processes running as you.

## Output (illustrative)

```
COMMAND   PID USER   FD   TYPE     DEVICE SIZE/OFF        NODE NAME
notepad  4812 rob    cwd   DIR 0x6a2f1c03          1125899907 C:\Users\rob
notepad  4812 rob    txt   REG 0x6a2f1c03   360448 2814749767 C:\Windows\System32\notepad.exe
notepad  4812 rob    mem   REG 0x6a2f1c03  2179032 2814749769 C:\Windows\System32\ntdll.dll
notepad  4812 rob    44r   REG 0x6a2f1c03     1830  562949954 C:\Users\rob\notes.txt
svchost  1104 NETWORK sock IPv4                0t0         TCP *:135 (LISTEN)
```

| Column  | Meaning |
|---------|---------|
| FD      | `cwd` current dir, `txt` program image, `mem` loaded DLL, `sock` TCP/UDP endpoint, otherwise the **handle value in hex** + access mode (`r` read, `w` write, `u` both) |
| TYPE    | `REG` file, `DIR` directory, `CHR` character device, `FIFO` pipe, `BLK` raw volume, `IPv4`/`IPv6` socket |
| DEVICE  | volume serial number |
| NODE    | NTFS file index (the Windows equivalent of an inode); `TCP`/`UDP` for sockets |

## Options

Selections are OR'ed together, as in lsof; `-a` ANDs them. A leading `^` excludes.

| Option | |
|---|---|
| `-p 123,456,^789` | PIDs |
| `-c name` / `-c /regex/i` / `-c ^name` | command name prefix / regex / exclude |
| `-u rob,^SYSTEM` | user names or SIDs |
| `-i [46][TCP\|UDP][@host][:port,port,lo-hi,service]` | network endpoints |
| `-sTCP:LISTEN` / `-sTCP:^TIME_WAIT` | TCP state filter |
| `names...` | who has these files (or `\\.\pipe\name` pipes) open |
| `+d dir` / `+D dir` | files open in dir / anywhere below dir |
| `-d cwd,txt,mem,sock,1A4` | FD filter (always AND'ed) |
| `-a` | AND the selections |
| `-t` | terse: PIDs only (handy for `taskkill`) |
| `-n` / `-P` | no host-name / port-name lookups |
| `-l` | show SIDs instead of user names |
| `-R` | add PPID column |
| `-o` | show file offset instead of size |
| `+c w` | COMMAND column width (0 = unlimited, default 15) |
| `-F [fields]` | machine-readable field output (`p c u L R f a t D s o i P T n`) |
| `-r [sec]` | repeat every N seconds |
| `-S [ms]` | handle-query timeout (default 250 ms) |
| `-w` | suppress warnings |

## Examples

```bat
lsof -i :80                       :: who is using port 80
lsof -nP -iTCP -sTCP:LISTEN       :: all listening TCP ports
lsof C:\data\app.log              :: who has this file locked
lsof +D C:\projects\web           :: everything open under a folder
lsof -a -c chrome -i              :: chrome's network connections
lsof -p 1234 -d ^mem              :: PID 1234 without the DLL list
for /f %p in ('lsof -t C:\x.db') do taskkill /pid %p
```

## How it works

* **Open handles** - `NtQuerySystemInformation(SystemExtendedHandleInformation)` snapshots every
  handle in the system. The File object-type index is found by opening a file and locating our own
  handle in the snapshot. Each file handle is duplicated into this process with `DuplicateHandle`
  and inspected with `GetFileType`, `GetFileInformationByHandle`, `GetFinalPathNameByHandle`, and
  `NtQueryObject` (for pipes and devices; NT device paths are mapped back to drive letters).
* **Hang protection** - querying a synchronous pipe with an I/O in progress blocks forever, so
  inspection runs on a worker thread with a timeout (`-S`); a stuck worker is abandoned and replaced.
* **cwd** - read from the target's PEB (`RTL_USER_PROCESS_PARAMETERS.CurrentDirectory`), including
  32-bit (WOW64) processes.
* **txt / mem** - `QueryFullProcessImageName` and `EnumProcessModulesEx`.
* **Sockets** - `GetExtendedTcpTable` / `GetExtendedUdpTable` (IPv4 and IPv6, with owning PID).
  Port names come from `%SystemRoot%\System32\drivers\etc\services`.
* **Users** - the process token's user SID, translated to an account name.
* `SeDebugPrivilege` is enabled when available so protected and other-user processes can be read.

## Differences from Unix lsof

* FD numbers are Windows handle values (hex), not small integers.
* Sockets show `sock` in the FD column; Windows doesn't link the TCP table to individual handles.
* `-d` is always applied as a filter (AND), which is how it's normally used.
* `-S` takes milliseconds, not seconds.
* Some kernel-protected processes (e.g. `csrss`, anti-malware services) may still deny access even
  when elevated.
