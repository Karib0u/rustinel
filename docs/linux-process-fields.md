# Linux process fields

A Linux process has two paths: `Image` is the file the kernel executed, and `ExecPath` is the path it was invoked with.

| Exec | `Image` | `ExecPath` |
| --- | --- | --- |
| Regular binary | `/usr/bin/curl` | `/usr/bin/curl` |
| Symlink | `/usr/bin/python3.12` | `/usr/bin/python3` |
| Merged `/usr` | `/usr/bin/bash` | `/bin/bash` |
| Multicall binary | `/usr/bin/busybox` | `/bin/sh` |
| Script with `#!/bin/bash` | `/usr/bin/bash` | `/tmp/x.sh` |
| memfd | `memfd:payload` | `/proc/self/fd/3` |
| systemd service start | `/usr/lib/systemd/systemd-executor` | `/proc/self/fd/15` |

Match `Image` to name the program that runs, and `ExecPath` for a script, a symlink, a multicall applet, or a descriptor path.
`ExecPath` is exactly what the caller passed, so it can be relative.
`ParentImage` and `ParentExecPath` are the same two values for the parent.
A parent that was already running when Rustinel started has no `ParentExecPath`.

A process in a container reports paths as the container sees them.
When the executed file cannot be resolved, `Image` is the invoked path and `ImageSource` is `execve` instead of `exe_file`, see [Limitations](limitations.md#linux).

## Attributes of the executed file

These fields are absent when the file could not be read:

| Field | `true` when |
| --- | --- |
| `ExecMemfd` | it is an anonymous `memfd_create` file |
| `ExecUnlinked` | it has no name on disk: a memfd, a deleted binary, or an `O_TMPFILE` file |
| `ExecSuid`, `ExecSgid` | it has the set-user-ID or set-group-ID mode bit |

For example, to find a program that runs from memory or was deleted before it started:

```yaml
detection:
  selection:
    ExecUnlinked: true
  condition: selection
```
