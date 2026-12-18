# 0014. Windows private ACLs: a fresh DACL by SID via SetAccessControl

## Status

Accepted

## Date

2026-12-17

## Context

The Windows installer must leave enrollment material, diagnostics, and restore tools readable by SYSTEM and Administrators and not by the interactive user. The first implementation tried `icacls /inheritance:r`. That flag removes inherited ACEs and keeps explicit ACEs already on the object, so a grant to the installing user survived. It also used the English name `BUILTIN\Administrators`, which does not exist on a Spanish Windows install (`icacls` error 1332). `Set-Acl` looks up account names and fails on a domain-joined machine whose trust relationship with the domain is broken, which is a state the installer still has to finish.

## Decision

`Set-PrivateAcl` in `dlp/endpoint/install-windows-endpoint.ps1` builds a new `DirectorySecurity` or `FileSecurity`, calls `SetAccessRuleProtection($true, $false)` so nothing is inherited and existing explicit ACEs are not preserved, and adds `FullControl` for `S-1-5-18` (SYSTEM) and `S-1-5-32-544` (Administrators) as `SecurityIdentifier` objects. It applies that descriptor with `SetAccessControl` on the item, or `FileSystemAclExtensions.SetAccessControl` when the method is not on the object. It does not call `icacls /inheritance:r` and it does not call `Set-Acl`.

## Consequences

Localized Windows and a broken domain trust do not block the ACL write, because no name is resolved. An explicit ACE that was on the file before the call is gone; that is the point. The connectivity test grants the current user and checks the grant does not survive. The cross-platform unit test only checks that the script contains the SIDs and does not contain `BUILTIN\Administrators`. Other scripts that still call `icacls` for a diagnostic directory are a separate path and are not this helper.

## Alternatives considered

- **`icacls /inheritance:r /grant:r` with SIDs.** Still keeps explicit ACEs. Rejected. The test that adds a user ACE exists because that happened.
- **`Set-Acl` after `Get-Acl`.** Name lookup fails when the domain is unreachable. Rejected.
- **A .NET access-control module shared with the agent.** Not needed for the install path. The helper is a few lines next to the only caller that creates those files.
