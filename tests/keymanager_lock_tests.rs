// SPDX-FileCopyrightText: 2026 Lithium Project
// SPDX-License-Identifier: AGPL-3.0-only

use lithium_core::ErrorKind;
use lithium_core::keys::{KeyManager, PublicCachePolicy, RotationErrorPolicy};

mod common;
use common::FileMk;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("lithium-km-lock-{tag}-{}", std::process::id()))
}

fn start(dir: &std::path::Path) -> lithium_core::Result<KeyManager<FileMk>> {
    KeyManager::start(
        dir,
        FileMk {
            path: dir.join("mk"),
        },
        PublicCachePolicy::RepairMissingOnly,
        RotationErrorPolicy::Callback(Box::new(|_| {})),
    )
}

#[test]
fn second_instance_on_same_store_is_rejected() {
    let dir = tmp_dir("reject");
    std::fs::remove_dir_all(&dir).ok();

    let km1 = start(&dir).unwrap();

    match start(&dir) {
        Err(e) => assert!(
            matches!(e.kind, ErrorKind::KeystoreLocked),
            "second instance must be rejected as locked, got {e:?}"
        ),
        Ok(_) => panic!("second instance must not acquire the store"),
    }

    drop(km1);
    start(&dir).expect("lock is released once the first instance drops");

    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(feature = "best-effort")]
#[test]
fn best_effort_still_rejects_a_live_second_instance() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lithium_core::keys::{KeyManagerConfig, MemoryLocking};

    let dir = tmp_dir("best-effort");
    std::fs::remove_dir_all(&dir).ok();

    let km1 = start(&dir).unwrap();

    let reported = Arc::new(AtomicUsize::new(0));
    let sink = reported.clone();
    let config =
        KeyManagerConfig::new(MemoryLocking::Require, PublicCachePolicy::RepairMissingOnly)
            .file_lock_best_effort(move |_| {
                sink.fetch_add(1, Ordering::SeqCst);
            });

    match KeyManager::start_with_config(
        &dir,
        FileMk {
            path: dir.join("mk"),
        },
        config,
        RotationErrorPolicy::Callback(Box::new(|_| {})),
    ) {
        Err(e) => assert!(
            matches!(e.kind, ErrorKind::KeystoreLocked),
            "best-effort must not bypass a live holder, got {e:?}"
        ),
        Ok(_) => panic!("two writers on one store must never coexist"),
    }
    assert_eq!(
        reported.load(Ordering::SeqCst),
        0,
        "callback fires only when locking is unsupported, not on contention"
    );

    drop(km1);
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(not(feature = "best-effort"))]
#[test]
fn best_effort_memory_locking_requires_the_feature() {
    use lithium_core::keys::{KeyManagerConfig, MemoryLocking};

    let dir = tmp_dir("gated-locking");
    std::fs::remove_dir_all(&dir).ok();

    match KeyManager::start_with_config(
        &dir,
        FileMk {
            path: dir.join("mk"),
        },
        KeyManagerConfig::new(
            MemoryLocking::BestEffort,
            PublicCachePolicy::RepairMissingOnly,
        ),
        RotationErrorPolicy::Callback(Box::new(|_| {})),
    ) {
        Err(e) => assert_eq!(
            e.kind,
            ErrorKind::MalformedInput {
                reason: "best_effort_locking_requires_feature"
            }
        ),
        Ok(_) => panic!("unlocked memory must not be reachable without the feature"),
    }
    assert!(!dir.exists(), "a rejected config must not touch the disk");
}

#[test]
fn different_kinds_do_not_contend() {
    let dir = tmp_dir("kinds");
    std::fs::remove_dir_all(&dir).ok();

    let _server = KeyManager::start(
        &dir.join("server"),
        FileMk {
            path: dir.join("server-mk"),
        },
        PublicCachePolicy::RepairMissingOnly,
        RotationErrorPolicy::Callback(Box::new(|_| {})),
    )
    .unwrap();
    let _user = KeyManager::start(
        &dir.join("user"),
        FileMk {
            path: dir.join("user-mk"),
        },
        PublicCachePolicy::RepairMissingOnly,
        RotationErrorPolicy::Callback(Box::new(|_| {})),
    )
    .expect("distinct store directories must not share a lock");

    std::fs::remove_dir_all(&dir).ok();
}
