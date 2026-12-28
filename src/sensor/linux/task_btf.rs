//! Resolve bounded probe-read plans from runtime BTF, without compiled layouts.
//! Encoding reference: https://docs.kernel.org/bpf/btf.html

use super::events::task_identity_abi::*;
use anyhow::{anyhow, bail, ensure, Context, Result};

pub const BTF_PATH: &str = "/sys/kernel/btf/vmlinux";
pub const FIELD_NAMES: [&str; FIELD_COUNT] = [
    "start_boottime",
    "euid",
    "egid",
    "mount_namespace",
    "pid_namespace",
    "network_namespace",
    "session_id",
    "tty_major",
    "tty_minor",
    "tty_index",
];

pub struct TaskPlans {
    pub plans: [ReadPlan; FIELD_COUNT],
    pub warnings: Vec<(String, String)>,
    pub ia32_status_offset: Result<u32>,
    pub exec_file: Result<super::exec_file_abi::ExecFileOffsets>,
    pub self_injection: Result<super::self_injection_abi::SelfInjectionOffsets>,
    pub namespaces: Result<super::namespace_abi::NamespaceOffsets>,
}

impl TaskPlans {
    pub fn load() -> Self {
        Self::resolve(
            std::fs::read(BTF_PATH)
                .context("reading kernel BTF")
                .and_then(|bytes| Btf::parse(&bytes)),
        )
    }

    fn resolve(btf: Result<Btf>) -> Self {
        let mut result = Self {
            plans: [ReadPlan::default(); FIELD_COUNT],
            warnings: Vec::new(),
            ia32_status_offset: if !cfg!(target_arch = "x86_64") {
                Err(anyhow!("IA32 activity requires an x86-64 host"))
            } else {
                match &btf {
                    Ok(btf) => btf.ia32_status_offset(),
                    Err(error) => Err(anyhow!("{error:#}")),
                }
            },
            exec_file: match &btf {
                Ok(btf) => btf.exec_file_offsets(),
                Err(error) => Err(anyhow!("{error:#}")),
            },
            self_injection: match &btf {
                Ok(btf) => btf.self_injection_offsets(),
                Err(error) => Err(anyhow!("{error:#}")),
            },
            namespaces: match &btf {
                Ok(btf) => btf.namespace_offsets(),
                Err(error) => Err(anyhow!("{error:#}")),
            },
        };
        for (index, name) in FIELD_NAMES.iter().enumerate() {
            let plan = match &btf {
                Ok(btf) => btf.plan(index),
                Err(error) => Err(anyhow!("{error:#}")),
            };
            match plan {
                Ok(plan) => result.plans[index] = plan,
                Err(error) => result
                    .warnings
                    .push((format!("linux_task_{name}"), format!("{error:#}"))),
            }
        }
        result
    }
}

#[derive(Debug)]
struct Member {
    name: String,
    ty: u32,
    bits: u32,
    bitfield: bool,
}

#[derive(Debug, Default)]
struct Type {
    name: String,
    kind: u32,
    size_type: u32,
    members: Vec<Member>,
    array: Option<(u32, u32)>,
    int_encoding: u32,
}

struct Btf {
    types: Vec<Type>,
}

fn word(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .context("truncated BTF word")?;
    Ok(u32::from_le_bytes(value.try_into()?))
}

impl Btf {
    fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.get(..4) == Some(&[0x9f, 0xeb, 1, 0]),
            "unsupported BTF header (expected little-endian v1)"
        );
        let header = word(bytes, 4)? as usize;
        ensure!(
            header >= 24 && header <= bytes.len(),
            "invalid BTF header length"
        );
        let section = |offset, length| -> Result<&[u8]> {
            let start = header
                .checked_add(word(bytes, offset)? as usize)
                .context("BTF offset overflow")?;
            let end = start
                .checked_add(word(bytes, length)? as usize)
                .context("BTF length overflow")?;
            bytes.get(start..end).context("truncated BTF section")
        };
        let data = section(8, 12)?;
        let strings = section(16, 20)?;
        ensure!(strings.first() == Some(&0), "invalid BTF string table");
        let name = |offset: u32| -> Result<String> {
            let tail = strings
                .get(offset as usize..)
                .context("invalid BTF string offset")?;
            let end = tail
                .iter()
                .position(|byte| *byte == 0)
                .context("unterminated BTF string")?;
            Ok(std::str::from_utf8(&tail[..end])?.to_owned())
        };
        let mut types = vec![Type::default()];
        let mut cursor = 0;
        while cursor < data.len() {
            let info = word(data, cursor + 4)?;
            let kind = (info >> 24) & 31;
            let count = (info & 0xffff) as usize;
            let extra = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                2 | 7..=12 | 16 | 18 => 0,
                _ => bail!("unsupported BTF kind {kind}"),
            };
            let mut ty = Type {
                name: name(word(data, cursor)?)?,
                kind,
                size_type: word(data, cursor + 8)?,
                ..Type::default()
            };
            cursor += 12;
            let payload = data
                .get(cursor..cursor + extra)
                .context("truncated BTF type")?;
            if kind == 4 || kind == 5 {
                for member in payload.as_chunks::<12>().0 {
                    let raw = word(member, 8)?;
                    let flagged = info >> 31 != 0;
                    ty.members.push(Member {
                        name: name(word(member, 0)?)?,
                        ty: word(member, 4)?,
                        bits: if flagged { raw & 0xffffff } else { raw },
                        bitfield: flagged && raw >> 24 != 0,
                    });
                }
            } else if kind == 13 {
                for param in payload.as_chunks::<8>().0 {
                    ty.members.push(Member {
                        name: name(word(param, 0)?)?,
                        ty: word(param, 4)?,
                        bits: 0,
                        bitfield: false,
                    });
                }
            } else if kind == 6 {
                for entry in payload.as_chunks::<8>().0 {
                    ty.members.push(Member {
                        name: name(word(entry, 0)?)?,
                        ty: 0,
                        bits: word(entry, 4)?,
                        bitfield: false,
                    });
                }
            } else if kind == 3 {
                ty.array = Some((word(payload, 0)?, word(payload, 8)?));
            } else if kind == 1 {
                ty.int_encoding = word(payload, 0)?;
            }
            types.push(ty);
            cursor += extra;
        }
        Ok(Self { types })
    }

    fn ty(&self, mut id: u32) -> Result<&Type> {
        for _ in 0..32 {
            let ty = self
                .types
                .get(id as usize)
                .context("invalid BTF type reference")?;
            if matches!(ty.kind, 8..=11 | 18) {
                id = ty.size_type;
            } else {
                return Ok(ty);
            }
        }
        bail!("cyclic BTF type reference")
    }

    fn member(&self, ty: &Type, name: &str, depth: usize) -> Result<(u32, u32)> {
        ensure!(
            depth < 16 && matches!(ty.kind, 4 | 5),
            "unsupported composite for {name}"
        );
        for member in &ty.members {
            if member.bitfield || member.bits % 8 != 0 {
                continue;
            }
            let offset = member.bits / 8;
            if member.name == name {
                let flexible = self
                    .ty(member.ty)?
                    .array
                    .is_some_and(|(_, count)| count == 0);
                ensure!(
                    offset < ty.size_type || (flexible && offset == ty.size_type),
                    "member outside struct: {name}"
                );
                return Ok((offset, member.ty));
            }
            if member.name.is_empty() {
                if let Ok((inner, id)) = self.member(self.ty(member.ty)?, name, depth + 1) {
                    return Ok((
                        offset
                            .checked_add(inner)
                            .context("member offset overflow")?,
                        id,
                    ));
                }
            }
        }
        bail!("missing or unsupported member {}.{name}", ty.name)
    }

    fn ia32_status_offset(&self) -> Result<u32> {
        ensure!(
            self.types
                .iter()
                .any(|ty| ty.kind == 12 && ty.name == "__ia32_sys_openat"),
            "kernel BTF has no IA32 emulation syscall"
        );
        let task = self
            .types
            .iter()
            .find(|ty| ty.kind == 4 && ty.name == "task_struct")
            .context("missing task_struct")?;
        let (thread_offset, thread_ty) = self.member(task, "thread_info", 0)?;
        let (status_offset, status_ty) = self.member(self.ty(thread_ty)?, "status", 0)?;
        self.scalar(self.ty(status_ty)?, 4)?;
        let offset = thread_offset
            .checked_add(status_offset)
            .context("IA32 status offset overflow")?;
        ensure!(
            offset <= task.size_type.saturating_sub(4),
            "IA32 status outside task_struct"
        );
        Ok(offset)
    }

    fn plan(&self, field: usize) -> Result<ReadPlan> {
        let path: &[&str] = match field {
            START_BOOTTIME => &["group_leader", "start_boottime"],
            EUID => &["cred", "euid", "val"],
            EGID => &["cred", "egid", "val"],
            MOUNT_NS => &["nsproxy", "mnt_ns", "ns", "inum"],
            PID_NS => &["thread_pid", "numbers", "@active", "ns", "ns", "inum"],
            NET_NS => &["nsproxy", "net_ns", "ns", "inum"],
            SESSION_ID => &["signal", "pids", "@session", "numbers", "@first", "nr"],
            TTY_MAJOR => &["signal", "tty", "driver", "major"],
            TTY_MINOR => &["signal", "tty", "driver", "minor_start"],
            TTY_INDEX => &["signal", "tty", "index"],
            _ => bail!("unknown task field"),
        };
        let mut ty = self
            .types
            .iter()
            .find(|ty| ty.kind == 4 && ty.name == "task_struct")
            .context("missing task_struct")?;
        let mut plan = ReadPlan::default();
        let mut step = ReadStep::default();
        let mut array_parent = None;
        for component in path {
            while ty.kind == 2 {
                ensure!((plan.len as usize) < MAX_STEPS - 1, "too many pointer hops");
                plan.steps[plan.len as usize] = step;
                plan.len += 1;
                step = ReadStep::default();
                ty = self.ty(ty.size_type)?;
            }
            if component.starts_with('@') {
                let (element, count) = ty.array.context("expected BTF array")?;
                ty = self.ty(element)?;
                let size = if ty.kind == 2 { 8 } else { ty.size_type };
                match *component {
                    "@active" => {
                        let parent = array_parent.context("missing pid array parent")?;
                        let (offset, level_type) = self.member(parent, "level", 0)?;
                        self.scalar(self.ty(level_type)?, 4)?;
                        ensure!(
                            size > 0 && size <= 255 && offset <= 65535,
                            "unsupported pid layout"
                        );
                        step.stride = size;
                        step.level_offset = offset;
                    }
                    "@session" => {
                        // PIDTYPE_SID is a kernel enum, resolved rather than assumed.
                        let sid = self.enum_value("pid_type", "PIDTYPE_SID")?;
                        ensure!(sid < count, "session PID index outside array");
                        step.offset = step
                            .offset
                            .checked_add(sid.checked_mul(size).context("array overflow")?)
                            .context("offset overflow")?;
                    }
                    "@first" => (),
                    _ => bail!("unsupported array selector"),
                }
            } else {
                array_parent = Some(ty);
                let (offset, id) = self.member(ty, component, 0)?;
                step.offset = step.offset.checked_add(offset).context("offset overflow")?;
                ty = self.ty(id)?;
            }
            ensure!(
                step.offset <= 65535 && step.offset + 32 * step.stride <= 65535,
                "BTF offset exceeds verifier bounds"
            );
        }
        self.scalar(ty, if field == START_BOOTTIME { 8 } else { 4 })?;
        plan.steps[plan.len as usize] = step;
        plan.len += 1;
        if matches!(field, START_BOOTTIME | EUID | EGID) {
            ensure!(
                plan.len == 2 && plan.steps.iter().all(|step| step.stride == 0),
                "unsupported credential or birth-time pointer layout"
            );
        }
        Ok(plan)
    }

    fn socket_field(&self, root: &str, path: &[&str], width: u32) -> Result<u32> {
        let mut ty = self
            .types
            .iter()
            .find(|ty| ty.kind == 4 && ty.name == root)
            .with_context(|| format!("missing {root}"))?;
        let mut offset = 0u32;
        for component in path {
            let (delta, id) = self.member(ty, component, 0)?;
            offset = offset
                .checked_add(delta)
                .context("socket offset overflow")?;
            ty = self.ty(id)?;
        }
        ensure!(offset <= 65535, "socket offset exceeds verifier bounds");
        match width {
            16 => ensure!(
                ty.kind == 4 && ty.size_type == 16,
                "unsupported IPv6 address layout"
            ),
            8 => {
                ensure!(ty.kind == 2, "expected socket pointer");
                let pointee = self.ty(ty.size_type)?;
                ensure!(
                    pointee.kind == 4 && pointee.name == "sock",
                    "expected pointer to sock"
                );
            }
            _ => self.scalar(ty, width)?,
        }
        Ok(offset)
    }

    fn file_field(&self, root: &str, path: &[&str], target: FileFieldType) -> Result<u32> {
        let mut ty = self
            .types
            .iter()
            .find(|ty| ty.kind == 4 && ty.name == root)
            .with_context(|| format!("missing {root}"))?;
        let mut offset = 0u32;
        for component in path {
            let (delta, id) = self.member(ty, component, 0)?;
            offset = offset
                .checked_add(delta)
                .context("file identity offset overflow")?;
            ty = self.ty(id)?;
        }
        ensure!(
            offset <= 65535,
            "file identity offset exceeds verifier bounds"
        );
        match target {
            FileFieldType::Scalar(width) => self.scalar(ty, width)?,
            FileFieldType::Pointer(name) => {
                ensure!(ty.kind == 2, "expected pointer to {name}");
                ensure!(
                    self.ty(ty.size_type)?.kind == 4 && self.ty(ty.size_type)?.name == name,
                    "expected pointer to {name}"
                );
            }
            FileFieldType::PointerToPointer(name) => {
                ensure!(ty.kind == 2, "expected pointer-to-pointer to {name}");
                let pointer = self.ty(ty.size_type)?;
                ensure!(pointer.kind == 2, "expected pointer-to-pointer to {name}");
                ensure!(
                    self.ty(pointer.size_type)?.kind == 4
                        && self.ty(pointer.size_type)?.name == name,
                    "expected pointer-to-pointer to {name}"
                );
            }
            FileFieldType::BytePointer => {
                ensure!(ty.kind == 2, "expected byte pointer");
                self.scalar(self.ty(ty.size_type)?, 1)?;
            }
            FileFieldType::Struct(name) => ensure!(
                ty.kind == 4 && ty.name == name,
                "expected embedded struct {name}"
            ),
        }
        Ok(offset)
    }

    /// Layout for resolving the executed file, or an error when any part of it
    /// differs from what the exec probe walks.
    fn exec_file_offsets(&self) -> Result<super::exec_file_abi::ExecFileOffsets> {
        use FileFieldType::{BytePointer, Pointer, Scalar, Struct};
        Ok(super::exec_file_abi::ExecFileOffsets {
            enabled: 1,
            task_mm: self.file_field("task_struct", &["mm"], Pointer("mm_struct"))?,
            mm_exe_file: self.file_field("mm_struct", &["exe_file"], Pointer("file"))?,
            file_inode: self.file_field("file", &["f_inode"], Pointer("inode"))?,
            file_mnt: self.file_field("file", &["f_path", "mnt"], Pointer("vfsmount"))?,
            file_dentry: self.file_field("file", &["f_path", "dentry"], Pointer("dentry"))?,
            inode_mode: self.file_field("inode", &["i_mode"], Scalar(2))?,
            inode_nlink: self.file_field("inode", &["i_nlink"], Scalar(4))?,
            dentry_parent: self.file_field("dentry", &["d_parent"], Pointer("dentry"))?,
            dentry_hash_len: self.file_field("dentry", &["d_name", "hash_len"], Scalar(8))?,
            dentry_name: self.file_field("dentry", &["d_name", "name"], BytePointer)?,
            mount_mnt: self.file_field("mount", &["mnt"], Struct("vfsmount"))?,
            mount_root: self.file_field("mount", &["mnt", "mnt_root"], Pointer("dentry"))?,
            mount_parent: self.file_field("mount", &["mnt_parent"], Pointer("mount"))?,
            mount_mountpoint: self.file_field("mount", &["mnt_mountpoint"], Pointer("dentry"))?,
            mount_ns: self.file_field("mount", &["mnt_ns"], Pointer("mnt_namespace"))?,
            mnt_ns_inum: self.file_field("mnt_namespace", &["ns", "inum"], Scalar(4))?,
            task_fs: self.file_field("task_struct", &["fs"], Pointer("fs_struct"))?,
            fs_root_mnt: self.file_field("fs_struct", &["root", "mnt"], Pointer("vfsmount"))?,
            fs_root_dentry: self.file_field("fs_struct", &["root", "dentry"], Pointer("dentry"))?,
        })
    }

    /// Layout for telling apart the kinds of memory a process makes executable.
    fn self_injection_offsets(&self) -> Result<super::self_injection_abi::SelfInjectionOffsets> {
        use FileFieldType::{Pointer, Scalar};
        let vma = "vm_area_struct";
        Ok(super::self_injection_abi::SelfInjectionOffsets {
            enabled: 1,
            vma_start: self.file_field(vma, &["vm_start"], Scalar(8))?,
            vma_end: self.file_field(vma, &["vm_end"], Scalar(8))?,
            vma_flags: self.file_field(vma, &["vm_flags"], Scalar(8))?,
            vma_file: self.file_field(vma, &["vm_file"], Pointer("file"))?,
            vma_mm: self.file_field(vma, &["vm_mm"], Pointer("mm_struct"))?,
            vma_anon_vma: self.file_field(vma, &["anon_vma"], Pointer("anon_vma"))?,
            mm_start_brk: self.file_field("mm_struct", &["start_brk"], Scalar(8))?,
            mm_brk: self.file_field("mm_struct", &["brk"], Scalar(8))?,
            mm_start_stack: self.file_field("mm_struct", &["start_stack"], Scalar(8))?,
            mm_exe_file: self.file_field("mm_struct", &["exe_file"], Pointer("file"))?,
            task_mm: self.file_field("task_struct", &["mm"], Pointer("mm_struct"))?,
            file_inode: self.file_field("file", &["f_inode"], Pointer("inode"))?,
            inode_nlink: self.file_field("inode", &["i_nlink"], Scalar(4))?,
        })
    }

    /// Layout for comparing a thread's namespaces. A type this kernel lacks, or
    /// keeps in another way, is left out; the others still work.
    fn namespace_offsets(&self) -> Result<super::namespace_abi::NamespaceOffsets> {
        use super::namespace_abi::{NamespaceOffsets, MISSING, TYPE_COUNT, TYPE_USER};
        use FileFieldType::{Pointer, Scalar};
        // In the order of the `TYPE_*` constants.
        const FIELDS: [(&str, &str); TYPE_COUNT] = [
            ("mnt_ns", "mnt_namespace"),
            ("pid_ns_for_children", "pid_namespace"),
            ("net_ns", "net"),
            ("ipc_ns", "ipc_namespace"),
            ("uts_ns", "uts_namespace"),
            ("user_ns", "user_namespace"),
            ("cgroup_ns", "cgroup_namespace"),
            ("time_ns_for_children", "time_namespace"),
        ];
        let mut offsets = NamespaceOffsets {
            enabled: 1,
            task_nsproxy: self.file_field("task_struct", &["nsproxy"], Pointer("nsproxy"))?,
            task_cred: self.file_field("task_struct", &["cred"], Pointer("cred"))?,
            pointers: [MISSING; TYPE_COUNT],
            ids: [MISSING; TYPE_COUNT],
        };
        let mut missing = None;
        for (index, (member, namespace)) in FIELDS.into_iter().enumerate() {
            let owner = if index == TYPE_USER {
                "cred"
            } else {
                "nsproxy"
            };
            let found = self
                .file_field(owner, &[member], Pointer(namespace))
                .and_then(|pointer| {
                    let id = self.file_field(namespace, &["ns", "inum"], Scalar(4))?;
                    Ok((pointer, id))
                });
            match found {
                Ok((pointer, id)) => {
                    offsets.pointers[index] = pointer;
                    offsets.ids[index] = id;
                }
                Err(error) => {
                    tracing::debug!(member, %error, "namespace type not on this kernel");
                    missing = Some(error);
                }
            }
        }
        match missing {
            Some(error) if offsets.pointers == [MISSING; TYPE_COUNT] => Err(error),
            _ => Ok(offsets),
        }
    }

    fn function_parameter(&self, function: &str, parameter: &str, pointee: &str) -> Result<usize> {
        let func = self
            .types
            .iter()
            .find(|ty| ty.kind == 12 && ty.name == function)
            .with_context(|| format!("missing function {function}"))?;
        let proto = self.ty(func.size_type)?;
        ensure!(proto.kind == 13, "missing function prototype");
        let (index, member) = proto
            .members
            .iter()
            .enumerate()
            .find(|(_, member)| member.name == parameter)
            .with_context(|| format!("missing parameter {function}.{parameter}"))?;
        let pointer = self.ty(member.ty)?;
        ensure!(pointer.kind == 2, "expected pointer parameter {parameter}");
        ensure!(
            self.ty(pointer.size_type)?.kind == 4 && self.ty(pointer.size_type)?.name == pointee,
            "unexpected parameter type for {function}.{parameter}"
        );
        Ok(index)
    }

    fn file_identity_layout(&self) -> Result<FileIdentityLayout> {
        use super::file_identity_abi::FileIdentityOffsets;
        let offsets = FileIdentityOffsets {
            enabled: 1,
            task_files: self.file_field(
                "task_struct",
                &["files"],
                FileFieldType::Pointer("files_struct"),
            )?,
            files_fdt: self.file_field(
                "files_struct",
                &["fdt"],
                FileFieldType::Pointer("fdtable"),
            )?,
            fdtable_max_fds: self.file_field("fdtable", &["max_fds"], FileFieldType::Scalar(4))?,
            fdtable_fd: self.file_field(
                "fdtable",
                &["fd"],
                FileFieldType::PointerToPointer("file"),
            )?,
            file_inode: self.file_field("file", &["f_inode"], FileFieldType::Pointer("inode"))?,
            dentry_inode: self.file_field(
                "dentry",
                &["d_inode"],
                FileFieldType::Pointer("inode"),
            )?,
            inode_ino: self.file_field("inode", &["i_ino"], FileFieldType::Scalar(8))?,
            inode_sb: self.file_field("inode", &["i_sb"], FileFieldType::Pointer("super_block"))?,
            super_block_dev: self.file_field(
                "super_block",
                &["s_dev"],
                FileFieldType::Scalar(4),
            )?,
            renamedata_old_dentry: self.file_field(
                "renamedata",
                &["old_dentry"],
                FileFieldType::Pointer("dentry"),
            )?,
        };
        Ok(FileIdentityLayout {
            offsets,
            unlink_program: dentry_program(
                "handle_vfs_unlink_identity",
                self.function_parameter("vfs_unlink", "dentry", "dentry")?,
            )?,
            rmdir_program: dentry_program(
                "handle_vfs_rmdir_identity",
                self.function_parameter("vfs_rmdir", "dentry", "dentry")?,
            )?,
            mkdir_program: dentry_program(
                "handle_vfs_mkdir_identity",
                self.function_parameter("vfs_mkdir", "dentry", "dentry")?,
            )?,
        })
    }

    fn socket_function(
        &self,
        name: &str,
        first_pointee: &str,
        returns_sock: bool,
    ) -> Result<usize> {
        let func = self
            .types
            .iter()
            .find(|ty| ty.kind == 12 && ty.name == name)
            .with_context(|| format!("missing function {name}"))?;
        let proto = self.ty(func.size_type)?;
        ensure!(proto.kind == 13, "missing function prototype");
        let ret = self.ty(proto.size_type)?;
        if returns_sock {
            ensure!(
                ret.kind == 2 && self.ty(ret.size_type)?.name == "sock",
                "unexpected accept return type"
            );
        } else {
            self.scalar(ret, 4)?;
        }
        let first = self.ty(proto
            .members
            .first()
            .context("missing socket parameter")?
            .ty)?;
        ensure!(first.kind == 2, "expected socket argument pointer");
        ensure!(
            self.ty(first.size_type)?.name == first_pointee,
            "unexpected socket argument"
        );
        Ok(proto.members.len())
    }

    fn socket_accept_program(&self) -> Result<&'static str> {
        ensure!(
            self.socket_function("inet_stream_connect", "socket", false)? == 4,
            "unsupported stream connect prototype"
        );
        ensure!(
            self.socket_function("inet_dgram_connect", "socket", false)? == 4,
            "unsupported datagram connect prototype"
        );
        let accept_args = self.socket_function("inet_csk_accept", "sock", true)?;
        ensure!(
            matches!(accept_args, 2 | 4),
            "unsupported accept prototype: {accept_args} arguments"
        );
        Ok(if accept_args == 2 {
            "handle_accept2"
        } else {
            "handle_accept4"
        })
    }

    fn socket_offsets(&self) -> Result<super::socket_tuple_abi::SocketOffsets> {
        use super::socket_tuple_abi::SocketOffsets;
        let field = |name, width| self.socket_field("sock", &["__sk_common", name], width);
        let (protocol, protocol_width) = match self.socket_field("sock", &["sk_protocol"], 1) {
            Ok(offset) => (offset, 1),
            Err(_) => (self.socket_field("sock", &["sk_protocol"], 2)?, 2),
        };
        Ok(SocketOffsets {
            socket_sk: self.socket_field("socket", &["sk"], 8)?,
            family: field("skc_family", 2)?,
            saddr: field("skc_rcv_saddr", 4)?,
            daddr: field("skc_daddr", 4)?,
            sport: field("skc_num", 2)?,
            dport: field("skc_dport", 2)?,
            saddr6: field("skc_v6_rcv_saddr", 16)?,
            daddr6: field("skc_v6_daddr", 16)?,
            protocol,
            protocol_width,
        })
    }

    fn socket_void_function(&self, name: &str, first_pointee: &str) -> Result<usize> {
        let func = self
            .types
            .iter()
            .find(|ty| ty.kind == 12 && ty.name == name)
            .with_context(|| format!("missing function {name}"))?;
        let proto = self.ty(func.size_type)?;
        ensure!(proto.kind == 13, "missing function prototype");
        let ret = self.ty(proto.size_type)?;
        ensure!(ret.kind == 0, "expected void return type for {name}");
        let first = self.ty(proto
            .members
            .first()
            .context("missing socket parameter")?
            .ty)?;
        ensure!(first.kind == 2, "expected socket argument pointer");
        ensure!(
            self.ty(first.size_type)?.name == first_pointee,
            "unexpected socket argument"
        );
        Ok(proto.members.len())
    }

    fn validate_listen(&self) -> Result<Vec<&'static str>> {
        ensure!(
            self.socket_function("inet_listen", "socket", false)? == 2,
            "unsupported inet_listen prototype"
        );
        const CLEANUP_CANDIDATES: [&str; 4] = [
            "inet_sock_destruct",
            "__inet_sock_destruct",
            "sk_destruct",
            "__sk_free",
        ];
        let mut candidates = Vec::new();
        for name in CLEANUP_CANDIDATES {
            if self
                .socket_void_function(name, "sock")
                .is_ok_and(|args| args == 1)
            {
                candidates.push(name);
            }
        }
        ensure!(
            !candidates.is_empty(),
            "missing socket cleanup function in BTF (tried {})",
            CLEANUP_CANDIDATES.join(", ")
        );
        Ok(candidates)
    }

    fn validate_udp_send(&self, name: &str) -> Result<()> {
        ensure!(
            self.socket_function(name, "sock", false)? == 3
                && self.function_parameter(name, "msg", "msghdr")? == 1,
            "unsupported {name} prototype"
        );
        Ok(())
    }

    fn udp_offsets(&self) -> Result<super::socket_tuple_abi::UdpOffsets> {
        let msg = self
            .types
            .iter()
            .find(|ty| ty.kind == 4 && ty.name == "msghdr")
            .context("missing msghdr")?;
        let (msg_name, ty) = self.member(msg, "msg_name", 0)?;
        ensure!(self.ty(ty)?.kind == 2, "msghdr.msg_name is not a pointer");
        ensure!(
            msg_name <= 65535,
            "UDP message offset exceeds verifier bounds"
        );
        Ok(super::socket_tuple_abi::UdpOffsets {
            state: self.socket_field("sock", &["__sk_common", "skc_state"], 1)?,
            msg_name,
        })
    }

    fn socket_layout(&self) -> Result<SocketLayout> {
        Ok(SocketLayout {
            offsets: self.socket_offsets()?,
            accept_program: self.socket_accept_program()?,
        })
    }

    fn scalar(&self, ty: &Type, width: u32) -> Result<()> {
        ensure!(
            ty.kind == 1 && ty.size_type == width && ty.int_encoding & 0xffffff == width * 8,
            "unsupported scalar width or bitfield"
        );
        Ok(())
    }

    fn enum_value(&self, name: &str, member: &str) -> Result<u32> {
        let ty = self
            .types
            .iter()
            .find(|ty| ty.kind == 6 && ty.name == name)
            .context("missing BTF enum")?;
        ty.members
            .iter()
            .find(|entry| entry.name == member)
            .map(|entry| entry.bits)
            .context("missing BTF enum value")
    }
}

enum FileFieldType {
    Scalar(u32),
    Pointer(&'static str),
    PointerToPointer(&'static str),
    BytePointer,
    Struct(&'static str),
}

fn dentry_program(prefix: &'static str, index: usize) -> Result<&'static str> {
    match (prefix, index) {
        ("handle_vfs_unlink_identity", 1) => Ok("handle_vfs_unlink_identity1"),
        ("handle_vfs_unlink_identity", 2) => Ok("handle_vfs_unlink_identity2"),
        ("handle_vfs_rmdir_identity", 1) => Ok("handle_vfs_rmdir_identity1"),
        ("handle_vfs_rmdir_identity", 2) => Ok("handle_vfs_rmdir_identity2"),
        ("handle_vfs_mkdir_identity", 1) => Ok("handle_vfs_mkdir_identity1"),
        ("handle_vfs_mkdir_identity", 2) => Ok("handle_vfs_mkdir_identity2"),
        _ => bail!("unsupported {prefix} dentry argument index {index}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ia32_status_offset_on_running_kernel() {
        let symbols = std::fs::read_to_string("/proc/kallsyms").unwrap_or_default();
        if !std::path::Path::new(BTF_PATH).exists()
            || !symbols
                .lines()
                .any(|line| line.ends_with(" __ia32_sys_openat"))
        {
            eprintln!("RUSTINEL_TEST_SKIPPED ia32_status_offset_on_running_kernel: IA32 kernel BTF unavailable");
            return;
        }
        let plans = TaskPlans::load();
        assert!(
            plans.ia32_status_offset.is_ok(),
            "{:?}",
            plans.ia32_status_offset
        );
    }

    fn fixture(cred_offset: u32, euid_offset: u32, euid_name: &str, width: u32) -> Vec<u8> {
        let mut strings = vec![0];
        let mut data = Vec::new();
        let mut name = |s: &str| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            offset
        };
        let mut words = |values: &[u32]| {
            for value in values {
                data.extend(value.to_le_bytes());
            }
        };
        words(&[name("u32"), 1 << 24, width, width * 8]); // 1
        words(&[name("kuid_t"), (4 << 24) | 1, width, name("val"), 1, 0]); // 2
        words(&[
            name("cred"),
            (4 << 24) | 2,
            64,
            name(euid_name),
            2,
            euid_offset * 8,
            name("egid"),
            2,
            40 * 8,
        ]); // 3
        words(&[0, 2 << 24, 3]); // 4 pointer
        words(&[
            name("task_struct"),
            (4 << 24) | 1,
            4096,
            name("cred"),
            4,
            cred_offset * 8,
        ]); // 5
        let mut bytes = vec![0x9f, 0xeb, 1, 0];
        for value in [
            24,
            0,
            data.len() as u32,
            data.len() as u32,
            strings.len() as u32,
        ] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(data);
        bytes.extend(strings);
        bytes
    }

    #[test]
    fn offsets_follow_running_layout_and_zero_is_valid() {
        for (cred, euid) in [(2720, 24), (2984, 20), (3328, 0)] {
            let plans = TaskPlans::resolve(Btf::parse(&fixture(cred, euid, "euid", 4)));
            assert_eq!(plans.plans[EUID].len, 2);
            assert_eq!(plans.plans[EUID].steps[0].offset, cred);
            assert_eq!(plans.plans[EUID].steps[1].offset, euid);
        }
    }

    #[test]
    fn missing_member_disables_only_affected_field() {
        let plans = TaskPlans::resolve(Btf::parse(&fixture(2720, 24, "renamed_euid", 4)));
        assert_eq!(plans.plans[EUID].len, 0);
        assert_eq!(plans.plans[EGID].len, 2);
        assert!(plans
            .warnings
            .iter()
            .any(|(name, _)| name == "linux_task_euid"));
        assert!(!plans
            .warnings
            .iter()
            .any(|(name, _)| name == "linux_task_egid"));
    }

    #[test]
    fn changed_scalar_width_is_disabled() {
        let plans = TaskPlans::resolve(Btf::parse(&fixture(2720, 24, "euid", 8)));
        assert_eq!(plans.plans[EUID].len, 0);
        assert_eq!(plans.plans[EGID].len, 0);
    }

    #[test]
    fn bitfields_and_unbounded_offsets_are_disabled() {
        let mut bytes = fixture(2720, 24, "euid", 4);
        // Header (24), int (16), kuid (24), then cred's header and members.
        let cred = 24 + 16 + 24;
        bytes[cred + 4..cred + 8].copy_from_slice(&((1u32 << 31) | (4 << 24) | 2).to_le_bytes());
        bytes[cred + 20..cred + 24].copy_from_slice(&((16u32 << 24) | (24 * 8)).to_le_bytes());
        let plans = TaskPlans::resolve(Btf::parse(&bytes));
        assert_eq!(plans.plans[EUID].len, 0);
        assert_eq!(plans.plans[EGID].len, 2);
        let plans = TaskPlans::resolve(Btf::parse(&fixture(65536, 24, "euid", 4)));
        assert_eq!(plans.plans[EUID].len, 0);
    }

    #[test]
    fn truncated_and_malformed_btf_never_panics() {
        let bytes = fixture(2720, 24, "euid", 4);
        for len in 0..bytes.len() {
            assert!(Btf::parse(&bytes[..len]).is_err());
        }
        for offset in [4, 8, 12, 16, 20] {
            let mut corrupt = bytes.clone();
            corrupt[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(Btf::parse(&corrupt).is_err());
        }
        let plans = TaskPlans::resolve(Btf::parse(&[]));
        assert_eq!(plans.warnings.len(), FIELD_COUNT);
        assert!(plans.plans.iter().all(|plan| plan.len == 0));
    }
}

/// Offset of `task_struct.tgid`, which the agent access probe compares with
/// the agent's PID.
pub fn task_tgid_offset() -> Result<u32> {
    Btf::parse(&std::fs::read(BTF_PATH).context("reading kernel BTF")?)?.task_tgid_offset()
}

impl Btf {
    fn task_tgid_offset(&self) -> Result<u32> {
        self.file_field("task_struct", &["tgid"], FileFieldType::Scalar(4))
    }
}

pub struct FileIdentityLayout {
    pub offsets: super::file_identity_abi::FileIdentityOffsets,
    pub unlink_program: &'static str,
    pub rmdir_program: &'static str,
    pub mkdir_program: &'static str,
}

impl FileIdentityLayout {
    pub fn load() -> Result<Self> {
        Self::from_bytes(&std::fs::read(BTF_PATH).context("reading kernel BTF")?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Btf::parse(bytes)?.file_identity_layout()
    }
}

pub(super) struct NetworkLayouts {
    pub offsets: super::socket_tuple_abi::SocketOffsets,
    pub accept_program: Result<&'static str>,
    pub listen: Result<Vec<&'static str>>,
    pub udp: Result<super::socket_tuple_abi::UdpOffsets>,
    pub udp4: Result<()>,
    pub udp6: Result<()>,
}

impl NetworkLayouts {
    pub fn load() -> Result<Self> {
        let bytes = std::fs::read(BTF_PATH).context("reading kernel BTF")?;
        let btf = Btf::parse(&bytes)?;
        Ok(Self {
            offsets: btf.socket_offsets()?,
            accept_program: btf.socket_accept_program(),
            listen: btf.validate_listen(),
            udp: btf.udp_offsets(),
            udp4: btf.validate_udp_send("udp_sendmsg"),
            udp6: btf.validate_udp_send("udpv6_sendmsg"),
        })
    }
}

pub struct SocketLayout {
    pub offsets: super::socket_tuple_abi::SocketOffsets,
    pub accept_program: &'static str,
}

impl SocketLayout {
    pub fn load() -> Result<Self> {
        Self::from_bytes(&std::fs::read(BTF_PATH).context("reading kernel BTF")?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Btf::parse(bytes)?.socket_layout()
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    fn fixture(protocol_offset: u32, accept_args: usize) -> Btf {
        let scalar = |size| Type {
            kind: 1,
            size_type: size,
            int_encoding: size * 8,
            ..Type::default()
        };
        let member = |name: &str, ty, offset: u32| Member {
            name: name.into(),
            ty,
            bits: offset * 8,
            bitfield: false,
        };
        let composite = |name: &str, size, members| Type {
            name: name.into(),
            kind: 4,
            size_type: size,
            members,
            ..Type::default()
        };
        let proto = |first, count, ret| Type {
            kind: 13,
            size_type: ret,
            members: (0..count)
                .map(|i| member("", if i == 0 { first } else { 3 }, 0))
                .collect(),
            ..Type::default()
        };
        let func = |name: &str, proto| Type {
            name: name.into(),
            kind: 12,
            size_type: proto,
            ..Type::default()
        };
        Btf {
            types: vec![
                Type::default(),
                scalar(1),
                scalar(2),
                scalar(4),                         // 0..3
                composite("in6_addr", 16, vec![]), // 4
                composite(
                    "sock_common",
                    128,
                    vec![
                        // 5
                        member("skc_daddr", 3, 0),
                        member("skc_rcv_saddr", 3, 4),
                        member("skc_dport", 2, 12),
                        member("skc_num", 2, 14),
                        member("skc_family", 2, 16),
                        member("skc_state", 1, 18),
                        member("skc_v6_daddr", 4, 56),
                        member("skc_v6_rcv_saddr", 4, 72),
                    ],
                ),
                composite(
                    "sock",
                    1024,
                    vec![
                        member("__sk_common", 5, 0),
                        member("sk_protocol", 2, protocol_offset),
                    ],
                ), // 6
                Type {
                    kind: 2,
                    size_type: 6,
                    ..Type::default()
                }, // 7
                composite("socket", 128, vec![member("sk", 7, 24)]), // 8
                Type {
                    kind: 2,
                    size_type: 8,
                    ..Type::default()
                }, // 9
                proto(9, 4, 3),                                      // 10
                func("inet_stream_connect", 10),
                func("inet_dgram_connect", 10), // 11,12
                proto(7, accept_args, 7),
                func("inet_csk_accept", 13), // 13,14
                Type {
                    kind: 2,
                    ..Type::default()
                }, // 15 void pointer
                composite("msghdr", 64, vec![member("msg_name", 15, 8)]), // 16
                Type {
                    kind: 2,
                    size_type: 16,
                    ..Type::default()
                }, // 17 msghdr pointer
                Type {
                    kind: 13,
                    size_type: 3,
                    members: vec![
                        member("sk", 7, 0),
                        member("msg", 17, 0),
                        member("len", 3, 0),
                    ],
                    ..Type::default()
                }, // 18
                func("udp_sendmsg", 18),
                func("udpv6_sendmsg", 18),
                proto(9, 2, 3),
                func("inet_listen", 21),
                proto(7, 1, 0),
                func("inet_sock_destruct", 23),
                func("sk_destruct", 23),
            ],
        }
    }

    #[test]
    fn socket_offsets_and_accept_index_follow_kernel_btf() {
        for (offset, args) in [(540, 4), (548, 4), (516, 4), (548, 2)] {
            let layout = fixture(offset, args).socket_layout().unwrap();
            assert_eq!(layout.offsets.protocol, offset);
            assert_eq!(layout.offsets.protocol_width, 2);
            assert_eq!(layout.offsets.daddr, 0);
            assert_eq!(layout.offsets.socket_sk, 24);
            assert_eq!(
                layout.accept_program,
                if args == 2 {
                    "handle_accept2"
                } else {
                    "handle_accept4"
                }
            );
        }
    }

    #[test]
    fn listen_and_udp_validate_their_own_kernel_layouts() {
        let mut btf = fixture(548, 3);
        // The connection tier can degrade independently.
        assert!(btf.socket_accept_program().is_err());
        assert_eq!(
            btf.validate_listen().unwrap(),
            vec!["inet_sock_destruct", "sk_destruct"]
        );
        assert!(btf.validate_udp_send("udp_sendmsg").is_ok());
        assert!(btf.validate_udp_send("udpv6_sendmsg").is_ok());
        let udp = btf.udp_offsets().unwrap();
        assert_eq!(udp.state, 18);
        assert_eq!(udp.msg_name, 8);

        // When a kernel drops inet_sock_destruct from BTF, sk_destruct serves
        // as the listen cleanup fallback.
        btf.types[24].name = "removed_inet_sock_destruct".into();
        assert_eq!(btf.validate_listen().unwrap(), vec!["sk_destruct"]);

        // Reject listen cleanup if no candidate has a void(struct sock *)
        // signature.
        btf.types[23].members[0].ty = 9; // struct socket * instead of struct sock *
        assert!(btf.validate_listen().is_err());
        btf.types[23].members[0].ty = 7;
        assert_eq!(btf.validate_listen().unwrap(), vec!["sk_destruct"]);

        btf.types[18].members.swap(1, 2);
        assert!(btf.validate_udp_send("udp_sendmsg").is_err());
        btf.types[21].members.pop();
        assert!(btf.validate_listen().is_err());
        btf.types[16].members[0].ty = 3;
        assert!(btf.udp_offsets().is_err());
    }

    #[test]
    fn unsupported_layouts_select_fallback_without_guessed_offsets() {
        assert!(SocketLayout::from_bytes(&[]).is_err());
        assert!(fixture(548, 3).socket_layout().is_err());
        assert!(fixture(65536, 4).socket_layout().is_err());
        let mut btf = fixture(548, 4);
        btf.types[6].members[1].name = "renamed_protocol".into();
        assert!(btf.socket_layout().is_err());
        btf.types[6].members[1].name = "sk_protocol".into();
        btf.types[6].members[1].bitfield = true;
        assert!(btf.socket_layout().is_err());
        btf.types[6].members[1].bitfield = false;
        btf.types[10].members.pop();
        assert!(btf.socket_layout().is_err());
    }

    #[test]
    fn protocol_width_is_resolved_and_unknown_width_is_rejected() {
        let mut btf = fixture(516, 4);
        btf.types[6].members[1].ty = 1;
        assert_eq!(btf.socket_layout().unwrap().offsets.protocol_width, 1);
        btf.types[6].members[1].ty = 3;
        assert!(btf.socket_layout().is_err());
    }
}

#[cfg(test)]
mod file_identity_tests {
    use super::*;

    fn fixture(dentry_index: usize) -> Btf {
        let scalar = |size| Type {
            kind: 1,
            size_type: size,
            int_encoding: size * 8,
            ..Type::default()
        };
        let member = |name: &str, ty, offset: u32| Member {
            name: name.into(),
            ty,
            bits: offset * 8,
            bitfield: false,
        };
        let composite = |name: &str, size, members| Type {
            name: name.into(),
            kind: 4,
            size_type: size,
            members,
            ..Type::default()
        };
        let pointer = |target| Type {
            kind: 2,
            size_type: target,
            ..Type::default()
        };
        let proto = |dentry_index| Type {
            kind: 13,
            size_type: 1,
            members: (0..=dentry_index)
                .map(|index| member(if index == dentry_index { "dentry" } else { "" }, 8, 0))
                .collect(),
            ..Type::default()
        };
        let func = |name: &str, prototype| Type {
            name: name.into(),
            kind: 12,
            size_type: prototype,
            ..Type::default()
        };
        Btf {
            types: vec![
                Type::default(),
                scalar(4), // 1
                scalar(8), // 2
                composite(
                    "inode",
                    256,
                    vec![member("i_ino", 2, 64), member("i_sb", 6, 72)],
                ), // 3
                pointer(3), // 4
                composite("super_block", 256, vec![member("s_dev", 1, 16)]), // 5
                pointer(5), // 6
                composite("dentry", 128, vec![member("d_inode", 4, 48)]), // 7
                pointer(7), // 8
                composite("file", 192, vec![member("f_inode", 4, 80)]), // 9
                pointer(9), // 10
                pointer(10), // 11
                composite(
                    "fdtable",
                    64,
                    vec![member("max_fds", 1, 0), member("fd", 11, 8)],
                ), // 12
                pointer(12), // 13
                composite("files_struct", 128, vec![member("fdt", 13, 24)]), // 14
                pointer(14), // 15
                composite("task_struct", 4096, vec![member("files", 15, 1024)]), // 16
                composite("renamedata", 64, vec![member("old_dentry", 8, 16)]), // 17
                proto(dentry_index), // 18
                func("vfs_unlink", 18), // 19
                proto(dentry_index), // 20
                func("vfs_rmdir", 20), // 21
                proto(dentry_index), // 22
                func("vfs_mkdir", 22), // 23
            ],
        }
    }

    #[test]
    fn file_offsets_and_dentry_arguments_follow_kernel_btf() {
        for index in [1, 2] {
            let layout = fixture(index).file_identity_layout().unwrap();
            assert_eq!(layout.offsets.enabled, 1);
            assert_eq!(layout.offsets.task_files, 1024);
            assert_eq!(layout.offsets.file_inode, 80);
            assert_eq!(layout.offsets.inode_ino, 64);
            assert_eq!(layout.offsets.super_block_dev, 16);
            assert_eq!(
                layout.unlink_program,
                if index == 1 {
                    "handle_vfs_unlink_identity1"
                } else {
                    "handle_vfs_unlink_identity2"
                }
            );
        }
    }

    #[test]
    fn unsupported_file_layout_selects_identity_fallback() {
        assert!(FileIdentityLayout::from_bytes(&[]).is_err());
        assert!(fixture(3).file_identity_layout().is_err());
        let mut btf = fixture(2);
        btf.types[3].members[0].name = "renamed_ino".into();
        assert!(btf.file_identity_layout().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_kernel_file_identity_layout_is_supported() {
        if std::fs::File::open("/sys/kernel/btf/vmlinux").is_err() {
            crate::utils::test_skip::skip("/sys/kernel/btf/vmlinux is not readable");
            return;
        }
        let layout = FileIdentityLayout::load().expect("running kernel file identity layout");
        assert_eq!(layout.offsets.enabled, 1);
    }
}

#[cfg(test)]
mod exec_file_tests {
    use super::*;

    const MOUNT: usize = 13;
    const DENTRY: usize = 10;

    /// The structures the exec probe walks, with the unions recent kernels wrap
    /// around `f_path`, `d_name` and `i_nlink`.
    fn fixture() -> Btf {
        let scalar = |size| Type {
            kind: 1,
            size_type: size,
            int_encoding: size * 8,
            ..Type::default()
        };
        let pointer = |target| Type {
            kind: 2,
            size_type: target,
            ..Type::default()
        };
        let member = |name: &str, ty, offset: u32| Member {
            name: name.into(),
            ty,
            bits: offset * 8,
            bitfield: false,
        };
        let composite = |name: &str, kind, size, members| Type {
            name: name.into(),
            kind,
            size_type: size,
            members,
            ..Type::default()
        };
        Btf {
            types: vec![
                Type::default(),
                scalar(1),                                          // 1
                scalar(2),                                          // 2
                scalar(4),                                          // 3
                scalar(8),                                          // 4
                pointer(1),                                         // 5
                composite("", 5, 4, vec![member("i_nlink", 3, 0)]), // 6
                composite(
                    "inode",
                    4,
                    600,
                    vec![member("i_mode", 2, 0), member("", 6, 72)],
                ), // 7
                pointer(7),                                         // 8
                composite(
                    "qstr",
                    4,
                    16,
                    vec![member("hash_len", 4, 0), member("name", 5, 8)],
                ), // 9
                composite(
                    "dentry",
                    4,
                    192,
                    vec![member("d_parent", 11, 24), member("d_name", 9, 32)],
                ), // 10
                pointer(10),                                        // 11
                composite("vfsmount", 4, 32, vec![member("mnt_root", 11, 0)]), // 12
                composite(
                    "mount",
                    4,
                    320,
                    vec![
                        member("mnt_parent", 14, 16),
                        member("mnt_mountpoint", 11, 24),
                        member("mnt", 12, 32),
                        member("mnt_ns", 17, 224),
                    ],
                ), // 13
                pointer(13),                                        // 14
                composite("ns_common", 4, 24, vec![member("inum", 3, 16)]), // 15
                composite("mnt_namespace", 4, 128, vec![member("ns", 15, 8)]), // 16
                pointer(16),                                        // 17
                pointer(12),                                        // 18
                composite(
                    "path",
                    4,
                    16,
                    vec![member("mnt", 18, 0), member("dentry", 11, 8)],
                ), // 19
                composite("", 5, 16, vec![member("f_path", 19, 0)]), // 20
                composite(
                    "file",
                    4,
                    184,
                    vec![member("f_inode", 8, 32), member("", 20, 64)],
                ), // 21
                pointer(21),                                        // 22
                composite(
                    "mm_struct",
                    4,
                    1400,
                    vec![
                        member("start_brk", 4, 360),
                        member("brk", 4, 368),
                        member("start_stack", 4, 376),
                        member("exe_file", 22, 936),
                    ],
                ), // 23
                pointer(23),                                        // 24
                composite("fs_struct", 4, 64, vec![member("root", 19, 24)]), // 25
                pointer(25),                                        // 26
                composite(
                    "task_struct",
                    4,
                    9000,
                    vec![
                        member("mm", 24, 2336),
                        member("tgid", 3, 2504),
                        member("fs", 26, 2600),
                        member("nsproxy", 35, 2608),
                        member("cred", 39, 2616),
                    ],
                ), // 27
                composite("anon_vma", 4, 104, Vec::new()),          // 28
                pointer(28),                                        // 29
                // Recent kernels wrap the range and the flags in unions.
                composite(
                    "",
                    4,
                    16,
                    vec![member("vm_start", 4, 0), member("vm_end", 4, 8)],
                ), // 30
                composite("", 5, 16, vec![member("", 30, 0)]), // 31
                composite(
                    "",
                    5,
                    8,
                    vec![member("vm_flags", 4, 0), member("__vm_flags", 4, 0)],
                ), // 32
                composite(
                    "vm_area_struct",
                    4,
                    256,
                    vec![
                        member("", 31, 0),
                        member("vm_mm", 24, 16),
                        member("", 32, 32),
                        member("anon_vma", 29, 120),
                        member("vm_file", 22, 144),
                    ],
                ), // 33
                composite(
                    "nsproxy",
                    4,
                    72,
                    vec![
                        member("mnt_ns", 17, 24),
                        member("pid_ns_for_children", 37, 32),
                    ],
                ), // 34
                pointer(34),                                   // 35
                composite("pid_namespace", 4, 256, vec![member("ns", 15, 120)]), // 36
                pointer(36),                                   // 37
                composite("cred", 4, 184, vec![member("user_ns", 41, 136)]), // 38
                pointer(38),                                   // 39
                composite("user_namespace", 4, 600, vec![member("ns", 15, 240)]), // 40
                pointer(40),                                   // 41
            ],
        }
    }

    #[test]
    fn task_tgid_offset_follows_kernel_btf() {
        assert_eq!(fixture().task_tgid_offset().unwrap(), 2504);
        assert!(fixture()
            .file_field("task_struct", &["mm"], FileFieldType::Scalar(4))
            .is_err());
    }

    #[test]
    fn exec_file_offsets_follow_kernel_btf() {
        let offsets = fixture().exec_file_offsets().unwrap();
        assert_eq!(offsets.enabled, 1);
        assert_eq!((offsets.task_mm, offsets.mm_exe_file), (2336, 936));
        assert_eq!((offsets.file_mnt, offsets.file_dentry), (64, 72));
        assert_eq!((offsets.inode_mode, offsets.inode_nlink), (0, 72));
        assert_eq!((offsets.dentry_hash_len, offsets.dentry_name), (32, 40));
        assert_eq!((offsets.mount_mnt, offsets.mount_root), (32, 32));
        assert_eq!((offsets.mount_ns, offsets.mnt_ns_inum), (224, 24));
        assert_eq!(
            (offsets.task_fs, offsets.fs_root_mnt, offsets.fs_root_dentry),
            (2600, 24, 32)
        );
    }

    #[test]
    fn an_unknown_layout_disables_resolution_as_a_whole() {
        let mut btf = fixture();
        btf.types[MOUNT].members[0].name = "renamed_parent".into();
        assert!(btf.exec_file_offsets().is_err());
        // An embedded vfsmount turned into a pointer would break `mnt - offset`.
        let mut btf = fixture();
        btf.types[MOUNT].members[2].ty = 18;
        assert!(btf.exec_file_offsets().is_err());
        let mut btf = fixture();
        btf.types[DENTRY].members[1].bitfield = true;
        assert!(btf.exec_file_offsets().is_err());
        assert!(TaskPlans::resolve(Btf::parse(&[])).exec_file.is_err());
    }

    #[test]
    fn self_injection_offsets_follow_kernel_btf() {
        let offsets = fixture().self_injection_offsets().unwrap();
        assert_eq!(offsets.enabled, 1);
        assert_eq!((offsets.vma_start, offsets.vma_end), (0, 8));
        assert_eq!((offsets.vma_mm, offsets.vma_flags), (16, 32));
        assert_eq!((offsets.vma_anon_vma, offsets.vma_file), (120, 144));
        assert_eq!((offsets.mm_start_brk, offsets.mm_brk), (360, 368));
        assert_eq!((offsets.mm_start_stack, offsets.mm_exe_file), (376, 936));
        assert_eq!((offsets.task_mm, offsets.inode_nlink), (2336, 72));

        let mut btf = fixture();
        btf.types[33].members[4].name = "renamed_file".into();
        assert!(btf.self_injection_offsets().is_err());
        assert!(TaskPlans::resolve(Btf::parse(&[])).self_injection.is_err());
    }

    #[test]
    fn namespace_offsets_leave_out_what_the_kernel_lacks() {
        use crate::sensor::linux::namespace_abi::{MISSING, TYPE_MNT, TYPE_PID, TYPE_USER};
        let offsets = fixture().namespace_offsets().unwrap();
        assert_eq!(offsets.enabled, 1);
        assert_eq!((offsets.task_nsproxy, offsets.task_cred), (2608, 2616));
        for (index, (pointer, id)) in offsets.pointers.into_iter().zip(offsets.ids).enumerate() {
            let expected = match index {
                TYPE_MNT => (24, 24),
                TYPE_PID => (32, 136),
                TYPE_USER => (136, 256),
                _ => (MISSING, MISSING),
            };
            assert_eq!((pointer, id), expected, "type {index}");
        }

        // Without the ID in `ns_common` there is nothing left to compare.
        let mut btf = fixture();
        btf.types[15].members[0].name = "renamed_inum".into();
        assert!(btf.namespace_offsets().is_err());
        assert!(TaskPlans::resolve(Btf::parse(&[])).namespaces.is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_kernel_namespace_layout_is_supported() {
        if std::fs::File::open(BTF_PATH).is_err() {
            crate::utils::test_skip::skip("/sys/kernel/btf/vmlinux is not readable");
            return;
        }
        let offsets = TaskPlans::load().namespaces.expect("running kernel layout");
        let missing = crate::sensor::linux::namespace_abi::MISSING;
        assert!(!offsets.pointers.contains(&missing), "{offsets:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_kernel_self_injection_layout_is_supported() {
        if std::fs::File::open(BTF_PATH).is_err() {
            crate::utils::test_skip::skip("/sys/kernel/btf/vmlinux is not readable");
            return;
        }
        let offsets = TaskPlans::load().self_injection;
        assert_eq!(offsets.expect("running kernel layout").enabled, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_kernel_exec_file_layout_is_supported() {
        if std::fs::File::open(BTF_PATH).is_err() {
            crate::utils::test_skip::skip("/sys/kernel/btf/vmlinux is not readable");
            return;
        }
        let offsets = TaskPlans::load().exec_file.expect("running kernel layout");
        assert_eq!(offsets.enabled, 1);
    }
}
