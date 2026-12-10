//! Bound the regression subprocess so a lock-order regression cannot hang CI.
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[test]
fn self_delivery_and_refresh_complete_without_deadlock() {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "self_delivery_worker",
            "--ignored",
            "--nocapture",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut output = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            assert!(status.success(), "lock regression worker failed: {output}");
            assert!(
                output.contains("both relay and refresh completed"),
                "worker did not execute: {output}"
            );
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("self-delivery and queued allocation refresh deadlocked");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "executed by the bounded parent regression"]
fn self_delivery_worker() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let table = Arc::new(miuturn::AllocationTable::new(
        "127.0.0.1".parse().unwrap(),
        "lock-test".into(),
    ));
    let channels = miuturn::ChannelTable::new();
    let client = "127.0.0.1:39001".parse().unwrap();
    let allocation = runtime
        .block_on(table.create_allocation(client, None, &channels))
        .unwrap();
    let relay = allocation.read().relayed_addr;
    let permissions = allocation.read().permissions.clone();
    permissions.write().insert(relay.ip());
    let blocked_permission = permissions.write();
    let (done_tx, done_rx) = mpsc::channel();
    let sender_table = table.clone();
    let handle = runtime.handle().clone();
    let sender_done = done_tx.clone();
    let sender = std::thread::spawn(move || {
        sender_done
            .send(
                handle
                    .block_on(sender_table.send_to_peer(&client, relay, b"self"))
                    .is_some(),
            )
            .unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while allocation.try_write().is_some() {
        assert!(
            Instant::now() < deadline,
            "sender never acquired its source lock"
        );
        std::thread::yield_now();
    }
    let writer_table = table.clone();
    let writer = std::thread::spawn(move || {
        done_tx
            .send(
                writer_table
                    .set_allocation_lifetime_exact(&relay, 600)
                    .is_ok(),
            )
            .unwrap();
    });
    // Existing source read blocks the writer; refusal of a new read proves
    // the writer is queued. No timing sleep is used to arrange the race.
    while allocation.try_read().is_some() {
        assert!(Instant::now() < deadline, "refresh never queued its write");
        std::thread::yield_now();
    }
    drop(blocked_permission);
    assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    sender.join().unwrap();
    writer.join().unwrap();
    table.remove_allocation(&relay, Some(&channels));
    runtime.shutdown_background();
    println!("both relay and refresh completed");
}
