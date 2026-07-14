# RpcScheduleTask

A Windows scheduled task creation tool that bypasses the standard Windows RPC Runtime (`RpcBinding*` / `NdrClientCall*`) by implementing raw DCE/RPC communication over named pipes with NTLM PKT_PRIVACY authentication via SSPI.

## Description

RpcScheduleTask communicates directly with the Windows Task Scheduler service (`ITaskSchedulerService`) through the `\\pipe\atsvc` named pipe. Instead of relying on the Windows RPC Runtime library, it manually constructs DCE/RPC PDUs (Protocol Data Units), performs a full NTLM authentication handshake using SSPI, and encrypts/decrypts RPC stub data with `EncryptMessage`/`DecryptMessage`.

The tool registers a scheduled task that executes a specified command every 5 minutes under the current user's context.

## Authentication Flow

```
1. bind PDU (type 11) + NTLM Type 1       → Server
2. bind_ack PDU (type 12) + NTLM Type 2   ← Server
3. alter_context PDU (type 14) + NTLM Type 3 → Server
4. alter_context_resp PDU (type 15)        ← Server
5. request: EncryptMessage encrypted stub  → Server
6. response: DecryptMessage decrypted stub ← Server
```

Uses `alter_context` (type 14) instead of `auth3` (type 16) for the third authentication step, as `alter_context` has a response PDU, maintaining write-read alternation and avoiding named pipe deadlocks.

## RPC Interface

| Property | Value |
|----------|-------|
| Interface | ITaskSchedulerService |
| UUID | `86d35949-83c9-4044-b424-db363231fd0c` |
| Version | 1.0 |
| Named Pipe | `\pipe\atsvc` |
| Auth Type | NTLM (0x0A) |
| Auth Level | PKT_PRIVACY (0x06) |


## Thanks
CreateSvcRpc by @x86matthew
