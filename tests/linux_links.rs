//! Live check of link events. Run through tests/ebpf_live_tests.sh.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustinel::models::{EventCategory, EventFields, NormalizedEvent};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::linux::ebpf::EbpfSensor;
use rustinel::sensor::{RawEvent, Sensor, SensorAction};
use rustinel::state::HostState;
use tokio::sync::mpsc::Receiver;

/// Start the sensor and collect its events.
fn start() -> (EbpfSensor, Events) {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let host = Arc::new(HostState::default());
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let (tx, raw) = tokio::sync::mpsc::channel(65_536);
    sensor.start(tx).unwrap();
    let normalizer = Normalizer::new(host);
    (sensor, Events { raw, normalizer })
}

/// An overlay mount, detached when dropped.
struct Overlay(CString);

impl Overlay {
    fn mount(lower: &Path, upper: &Path, work: &Path, merged: &Path) -> Self {
        let options = CString::new(format!(
            "lowerdir={},upperdir={},workdir={}",
            lower.display(),
            upper.display(),
            work.display()
        ))
        .unwrap();
        let target = CString::new(merged.to_str().unwrap()).unwrap();
        // SAFETY: every argument is NUL-terminated and outlives the call.
        let result = unsafe {
            libc::mount(
                c"overlay".as_ptr(),
                target.as_ptr(),
                c"overlay".as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        };
        assert_eq!(result, 0, "mount: {}", std::io::Error::last_os_error());
        Self(target)
    }
}

impl Drop for Overlay {
    fn drop(&mut self) {
        // SAFETY: the target is NUL-terminated; only this test's mount is there.
        unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
    }
}

struct Events {
    raw: Receiver<RawEvent>,
    normalizer: Normalizer,
}

impl Events {
    /// The next create event for `path` by this process.
    async fn create(&mut self, path: &Path) -> NormalizedEvent {
        self.create_without(path, Path::new("")).await
    }

    /// Like [`Self::create`], failing if `refused` is reported first.
    async fn create_without(&mut self, path: &Path, refused: &Path) -> NormalizedEvent {
        self.next(SensorAction::Create, path, refused).await
    }

    /// The next rename to `path` by this process.
    async fn rename(&mut self, path: &Path) -> NormalizedEvent {
        self.next(SensorAction::Rename, path, Path::new("")).await
    }

    async fn next(&mut self, action: SensorAction, path: &Path, refused: &Path) -> NormalizedEvent {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let event = self.raw.recv().await.expect("sensor stopped");
                if event.category() != EventCategory::File
                    || event.action != action
                    || event.pid != Some(std::process::id())
                {
                    continue;
                }
                let event = self.normalizer.normalize(&event).unwrap();
                assert_ne!(
                    event.get_field("TargetFilename"),
                    refused.to_str(),
                    "a refused link was reported"
                );
                if event.get_field("TargetFilename") == path.to_str() {
                    return event;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {action:?} event for {}", path.display()))
    }
}

fn link(event: &NormalizedEvent) -> (Option<&str>, Option<&str>) {
    (event.get_field("LinkType"), event.get_field("LinkTarget"))
}

fn inode(event: &NormalizedEvent) -> Option<u64> {
    let EventFields::FileEvent(fields) = &event.fields else {
        panic!("expected file fields");
    };
    fields.file_identity.map(|identity| identity.inode)
}

fn linkat(old_fd: i32, old: &str, new: &Path, flags: i32) -> i32 {
    let old = CString::new(old).unwrap();
    let new = CString::new(new.to_str().unwrap()).unwrap();
    // SAFETY: both names are NUL-terminated and outlive the call.
    unsafe { libc::linkat(old_fd, old.as_ptr(), libc::AT_FDCWD, new.as_ptr(), flags) }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_links_name_their_target_and_unnamed_files_are_creates() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let original = root.join("original");
    std::fs::write(&original, b"content").unwrap();
    let original_inode = std::fs::metadata(&original).unwrap().ino();

    let (sensor, mut events) = start();

    let hard = root.join("hard");
    std::fs::hard_link(&original, &hard).unwrap();
    let event = events.create(&hard).await;
    assert_eq!(link(&event), (Some("hard"), original.to_str()));
    assert_eq!(inode(&event), Some(original_inode));

    let absolute = root.join("absolute");
    symlink("/etc/shadow", &absolute).unwrap();
    let event = events.create(&absolute).await;
    assert_eq!(link(&event), (Some("symbolic"), Some("/etc/shadow")));

    std::fs::create_dir(root.join("sub")).unwrap();
    let relative = root.join("sub/relative");
    symlink("../original", &relative).unwrap();
    let event = events.create(&relative).await;
    assert_eq!(link(&event), (Some("symbolic"), original.to_str()));

    // A name relative to an open directory resolves like any other file event.
    let descriptor = std::fs::File::open(&root).unwrap();
    let from_descriptor = root.join("from-descriptor");
    assert_eq!(
        linkat(descriptor.as_raw_fd(), "original", &from_descriptor, 0),
        0
    );
    let event = events.create(&from_descriptor).await;
    assert_eq!(link(&event), (Some("hard"), original.to_str()));

    // An unnamed file gets its first name, through both documented ways.
    for (name, by_path) in [("by-path", true), ("by-descriptor", false)] {
        let mut unnamed = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_TMPFILE)
            .open(&root)
            .expect("the temporary filesystem supports O_TMPFILE");
        unnamed.write_all(b"new content").unwrap();
        let fd = unnamed.as_raw_fd();
        // The name is taken, so this fails and must not be reported.
        assert_eq!(linkat(fd, "", &hard, libc::AT_EMPTY_PATH), -1);

        let published = root.join(name);
        let result = if by_path {
            let path = format!("/proc/self/fd/{fd}");
            linkat(libc::AT_FDCWD, &path, &published, libc::AT_SYMLINK_FOLLOW)
        } else {
            linkat(fd, "", &published, libc::AT_EMPTY_PATH)
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());

        let event = events.create_without(&published, &hard).await;
        assert_eq!(link(&event), (None, None), "{name}");
        assert_eq!(
            inode(&event),
            Some(std::fs::metadata(&published).unwrap().ino()),
            "{name}"
        );
    }

    sensor.shutdown();
}

/// The names given to the syscall hide the file; the kernel's do not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, overlayfs, and a built eBPF object"]
async fn live_links_report_the_paths_the_kernel_found() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let real = root.join("real");
    std::fs::create_dir(&real).unwrap();
    let original = real.join("original");
    std::fs::write(&original, b"content").unwrap();
    let alias = root.join("alias");
    symlink(&real, &alias).unwrap();

    let [lower, upper, work, merged] = ["lower", "upper", "work", "merged"].map(|name| {
        let path = root.join(name);
        std::fs::create_dir(&path).unwrap();
        path
    });
    std::fs::write(lower.join("from-image"), b"content").unwrap();
    let _overlay = Overlay::mount(&lower, &upper, &work, &merged);

    let (sensor, mut events) = start();

    let file = std::fs::File::open(&original).unwrap();
    let fd = file.as_raw_fd();
    let by_path = root.join("by-path");
    let magic = format!("/proc/self/fd/{fd}");
    assert_eq!(
        linkat(libc::AT_FDCWD, &magic, &by_path, libc::AT_SYMLINK_FOLLOW),
        0
    );
    let event = events.create(&by_path).await;
    assert_eq!(link(&event), (Some("hard"), original.to_str()));

    let by_descriptor = root.join("by-descriptor");
    assert_eq!(linkat(fd, "", &by_descriptor, libc::AT_EMPTY_PATH), 0);
    let event = events.create(&by_descriptor).await;
    assert_eq!(link(&event), (Some("hard"), original.to_str()));

    // Both names lead through a symbolic link to a directory.
    std::fs::hard_link(alias.join("original"), alias.join("hard")).unwrap();
    let event = events.create(&real.join("hard")).await;
    assert_eq!(link(&event), (Some("hard"), original.to_str()));

    symlink("original", alias.join("symbolic")).unwrap();
    let event = events.create(&real.join("symbolic")).await;
    assert_eq!(link(&event), (Some("symbolic"), original.to_str()));

    // overlayfs first copies the file up, by linking an unnamed copy.
    let image_file = merged.join("from-image");
    let linked = merged.join("linked");
    std::fs::hard_link(&image_file, &linked).unwrap();
    let event = events.create(&linked).await;
    assert_eq!(link(&event), (Some("hard"), image_file.to_str()));

    sensor.shutdown();
}

/// What `ln -sf` does when the name is taken, on an ordinary filesystem and on
/// overlayfs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, overlayfs, and a built eBPF object"]
async fn live_renamed_symbolic_links_keep_their_target() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let [lower, upper, work, merged, plain] =
        ["lower", "upper", "work", "merged", "plain"].map(|name| {
            let path = root.join(name);
            std::fs::create_dir(&path).unwrap();
            path
        });
    let old = plain.join("made-before");
    symlink("/dev/null", &old).unwrap();
    let _overlay = Overlay::mount(&lower, &upper, &work, &merged);

    let (sensor, mut events) = start();

    for folder in [&plain, &merged] {
        let history = folder.join(".bash_history");
        std::fs::write(&history, b"content").unwrap();
        let temporary = folder.join("CuAAAAAA");
        symlink("/dev/null", &temporary).unwrap();
        std::fs::rename(&temporary, &history).unwrap();
        let event = events.rename(&history).await;
        assert_eq!(link(&event), (Some("symbolic"), Some("/dev/null")));
        assert_eq!(event.get_field("SourceFilename"), temporary.to_str());

        // Relative text is followed from the new place.
        let relative = folder.join("relative");
        symlink("../target", &relative).unwrap();
        std::fs::create_dir(folder.join("sub")).unwrap();
        let moved = folder.join("sub/relative");
        std::fs::rename(&relative, &moved).unwrap();
        let event = events.rename(&moved).await;
        assert_eq!(
            link(&event),
            (Some("symbolic"), folder.join("target").to_str())
        );

        // An ordinary file says nothing about links.
        let file = folder.join("file");
        std::fs::write(&file, b"content").unwrap();
        let renamed = folder.join("renamed");
        std::fs::rename(&file, &renamed).unwrap();
        assert_eq!(link(&events.rename(&renamed).await), (None, None));
    }

    let moved = plain.join("moved");
    std::fs::rename(&old, &moved).unwrap();
    assert_eq!(link(&events.rename(&moved).await), (Some("symbolic"), None));

    sensor.shutdown();
}
