//! Runtime layout used to resolve the file behind a process, shared by the
//! loader and the exec probe.

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ExecFileOffsets {
    /// Zero disables every read. Set only after the complete layout validates.
    pub enabled: u32,
    pub task_mm: u32,
    pub mm_exe_file: u32,
    pub file_inode: u32,
    /// `file.f_path.mnt`.
    pub file_mnt: u32,
    /// `file.f_path.dentry`.
    pub file_dentry: u32,
    pub inode_mode: u32,
    pub inode_nlink: u32,
    pub dentry_parent: u32,
    /// `dentry.d_name.hash_len`: the hash in the low half, the length in the
    /// high half.
    pub dentry_hash_len: u32,
    /// `dentry.d_name.name`.
    pub dentry_name: u32,
    /// `mount.mnt`, the `vfsmount` embedded in its `mount`.
    pub mount_mnt: u32,
    /// `mount.mnt.mnt_root`.
    pub mount_root: u32,
    pub mount_parent: u32,
    pub mount_mountpoint: u32,
    pub mount_ns: u32,
    /// `mnt_namespace.ns.inum`.
    pub mnt_ns_inum: u32,
    /// `task_struct.fs` (`struct fs_struct *`).
    pub task_fs: u32,
    /// `fs_struct.root.mnt`.
    pub fs_root_mnt: u32,
    /// `fs_struct.root.dentry`.
    pub fs_root_dentry: u32,
}

#[cfg(feature = "aya")]
crate::impl_pod!(ExecFileOffsets);
