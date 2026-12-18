# 0013. Linux pre-write control with fanotify permission events and USBGuard

## Status

Proposed

## Date

2026-12-17

## Context

Linux encrypt-on-egress marks removable filesystems with fanotify and reacts to `FAN_CLOSE_WRITE` (`0x08`) after the writer closes the file. `fanotify_init` is called with `FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE` and the mark is `FAN_MARK_ADD | FAN_MARK_FILESYSTEM` (`dlp/endpoint/ferrispector.py`). That is a notification. It does not ask the kernel for permission, so it cannot stop the write. [ROADMAP.md](../ROADMAP.md) phase 2 names "fanotify permission events + USBGuard" and "Kernel 5.x+". The man pages are more specific than that sentence. Sources used here: `fanotify_mark(2)` and `fanotify(7)` as published on man7.org (pages current as of 2026-12-17), and the Linux 6.14 merge `8883957b3c9de2087fb6cf9691c1188cccf1ac9c`, which took `FAN_PRE_ACCESS` and dropped `FS_PRE_MODIFY`.

## Decision

Do not describe today's guard as pre-write. A later Linux control may use permission events and USBGuard, with the limits below written into the design before any code claims a deny.

What fanotify can deny:

- `FAN_OPEN_PERM` (original permission event; `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` and `FAN_CLASS_CONTENT` or `FAN_CLASS_PRE_CONTENT`; `CAP_SYS_ADMIN`) can deny `open` of a file that already exists. That can stop a process from opening a classified file for read, or from opening a destination for write. At open time the new bytes are not in the file, so the decision cannot depend on them.
- `FAN_ACCESS_PERM` can deny a read of an existing file. Same limit: it sees the file that is already there.
- `FAN_PRE_ACCESS` (Linux 6.14, `FAN_CLASS_PRE_CONTENT`) fires before read or write access to a range and can fail that access. Its documented purpose is to let a listener fill content first (hierarchical storage). The event carries a range, not the bytes the writer is about to store. Denying it blocks the access for everyone, not "only if this buffer is a credential".

What fanotify cannot do:

- There is no mainline `FAN_PRE_MODIFY` / write-permission event that hands the listener the new bytes and waits. That flag was proposed and dropped before the 6.14 merge. It is not in the current `fanotify_mark(2)` page.
- `mmap`, `msync`, and `munmap` writes are not reported (`fanotify(7)`).
- Events generated on a network server are not reported to a client watching a local mount.
- The queue can overflow and drop events. If a permission group is closed, pending permission events are allowed. A dead listener fail-opens.
- Marking a directory is not a recursive watch. The current agent avoids that class of race by marking the filesystem (`FAN_MARK_FILESYSTEM`, since Linux 4.20). A permission design should do the same, not a per-directory walk.
- Content-based deny of a copy onto USB still requires the bytes to exist somewhere readable. If the source is outside the watched set, the first time the bytes exist on the USB filesystem is the write itself. Permission events on that mount can only allow or deny the operation blindly, which is a device block, not DLP.

USBGuard is not in this repository. It is a userspace daemon on the kernel USB authorization interface. It can refuse a device before it is mounted. It does not read files. It is the right tool for "this host may not use USB storage at all", next to the Windows removable-storage policy, and the wrong tool for "this file is a credential".

Kernel floor for a permission-based experiment: fanotify itself is old (2.6.37), permission events need `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` (often off in containers), `FAN_MARK_FILESYSTEM` needs 4.20, and `FAN_PRE_ACCESS` needs 6.14. "Kernel 5.x" in the roadmap is not the floor for `FAN_PRE_ACCESS` and is stricter than the floor for the close-write guard that ships today.

## Consequences

Phase 2 on Linux should be specified as one of: deny open of files the agent has already classified; block the USB device with USBGuard; or keep post-write encryption. It should not be specified as "inspect the write and cancel it" until a kernel interface actually provides those bytes. A permission listener must bound its response time. The CI loop-device test does not enable permission events and must not be cited as proof of a deny.

## Alternatives considered

- **Stay on `FAN_CLOSE_WRITE` forever.** This is the shipping behavior ([ADR 0003](0003-post-write-encrypt-on-egress.md)). It is the fallback, not the phase-2 goal, because the plaintext is already on the media.
- **`FAN_OPEN_PERM` on the source file only.** Useful when the sensitive file lives in a watch root and the copy reads it through the filesystem API. It misses a process that already has the bytes in memory, and it does not classify a file that is created on the USB stick.
- **LD_PRELOAD or a FUSE mount over `/media`.** Rejected as the default. Preload misses static binaries and does not cover mounts the user creates elsewhere. FUSE changes the device the user sees and breaks automount.
