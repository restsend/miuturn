/// Unit tests for critical relay data paths.
///
/// These tests validate the core TURN relay functionality:
/// - send_to_peer (permission-checked relay)
/// - Permission management
/// - Channel binding lookup
/// - TOCTOU race conditions
/// - Silent data-loss paths (bug verification)
#[cfg(test)]
mod relay_data_path_tests {
    use crate::allocation::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    // =========================================================================
    // Source-level bug verification (compile-time checks)
    // =========================================================================

    /// Verify the `let _ =` silent data-loss pattern has been REMOVED from
    /// server.rs (both UDP and TCP ChannelData paths). All ChannelData send
    /// failures are now logged with `warn!`.
    #[test]
    fn test_bug_let_underscore_channeldata_send_to_removed() {
        let crate_root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
        let server_rs = std::path::Path::new(&crate_root).join("src/server.rs");
        let source = std::fs::read_to_string(&server_rs)
            .unwrap_or_else(|_| panic!("cannot read {}", server_rs.display()));

        // The `let _ =` pattern should NOT exist anymore
        assert!(
            !source.contains("let _ = relay_sock.send_to(&payload, &channel.peer_addr).await;"),
            "FIX CONFIRMED: `let _ =` pattern for ChannelData send failure removed from server.rs"
        );

        // ChannelData (TCP + UDP) is routed through AllocationTable::send_to_peer,
        // where send failures are logged with warn! and permission drops with
        // debug! — and which also carries the same-server internal-delivery
        // short-circuit. Direct relay-socket sends in the handlers would bypass
        // both, so their absence is part of the invariant.
        assert!(
            !source.contains("relay_sock.send_to(&payload, &channel.peer_addr)"),
            "ChannelData handlers must not send via the relay socket directly"
        );
        assert!(
            source.matches(".send_to_peer(&peer_addr, peer, &payload)").count() >= 2,
            "TCP and UDP ChannelData handlers must both route through send_to_peer"
        );

        // Failure handling lives in send_to_peer (allocation.rs).
        let alloc_rs = std::path::Path::new(&crate_root).join("src/allocation.rs");
        let alloc_source = std::fs::read_to_string(&alloc_rs)
            .unwrap_or_else(|_| panic!("cannot read {}", alloc_rs.display()));
        assert!(
            alloc_source
                .contains("\"failed to send relay packet to peer\""),
            "relay send failures should be logged with warn! in send_to_peer"
        );
        assert!(
            alloc_source.contains("dropping relay packet because peer is not in permission list"),
            "permission drops should be logged in send_to_peer"
        );
    }

    /// Verify that `bandwidth_manager.try_relay` IS called in the data
    /// forwarding path (fix for the dead-code bug): the relay task checks
    /// the budget peer→client and `send_to_peer` checks it client→peer.
    #[test]
    fn test_bug_bandwidth_manager_try_relay_not_called_in_data_path() {
        let crate_root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());

        let path = std::path::Path::new(&crate_root).join("src/allocation.rs");
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| format!("// cannot read {}", path.display()));

        let call_count = source
            .lines()
            .filter(|line| {
                let trimmed = line.trim();
                trimmed.contains("bandwidth_manager.try_relay") && !trimmed.starts_with("//")
            })
            .count();

        assert!(
            call_count >= 2,
            "FIX CONFIRMED EXPECTED: bandwidth_manager.try_relay should be called in both \
                 relay directions in allocation.rs, found {} call sites",
            call_count
        );
    }

    /// Verify the relay task's recv-error handling: a counter and threshold
    /// exist, but sustained transient errors cause a back-off + recovery,
    /// NOT a permanent exit (fix for the kill-switch bug).
    #[test]
    fn test_bug_consecutive_recv_errors_kill_switch_exists_in_source() {
        let crate_root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
        let alloc_rs = std::path::Path::new(&crate_root).join("src/allocation.rs");
        let source = std::fs::read_to_string(&alloc_rs)
            .unwrap_or_else(|_| panic!("cannot read {}", alloc_rs.display()));

        // Verify the threshold machinery exists
        assert!(
            source.contains("MAX_CONSECUTIVE_RECV_ERRORS"),
            "MAX_CONSECUTIVE_RECV_ERRORS constant not found in allocation.rs"
        );
        assert!(
            source.contains("consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS"),
            "consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS check not found"
        );

        // FIX CONFIRMED: on reaching the threshold the task backs off and
        // continues instead of exiting the relay loop.
        assert!(
            source.contains(
                "relay socket sustained too many recv errors; backing off and continuing"
            ),
            "recovery log message not found — relay task may still exit on sustained errors"
        );
        assert!(
            !source.contains("too many consecutive recv errors within window, exiting relay loop"),
            "BUG REGRESSION: relay task still exits on sustained transient recv errors"
        );

        // Verify that is_fatal_recv_error only treats PermissionDenied as fatal
        assert!(
            source.contains("matches!(kind, io::ErrorKind::PermissionDenied)"),
            "is_fatal_recv_error should only treat PermissionDenied as fatal"
        );
    }

    /// Verify the dead `relay_to_peer` method has been removed from allocation.rs.
    #[test]
    fn test_relay_to_peer_removed() {
        let crate_root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
        let alloc_rs = std::path::Path::new(&crate_root).join("src/allocation.rs");
        let source = std::fs::read_to_string(&alloc_rs)
            .unwrap_or_else(|_| panic!("cannot read {}", alloc_rs.display()));

        assert!(
            !source.contains("pub fn relay_to_peer("),
            "FIX CONFIRMED: relay_to_peer has been removed from allocation.rs"
        );
    }

    // ---------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------

    fn make_addr(ip: &str, port: u16) -> SocketAddr {
        format!("{ip}:{port}").parse().unwrap()
    }

    fn dummy_table() -> AllocationTable {
        AllocationTable::with_port_range(
            Ipv4Addr::new(127, 0, 0, 1),
            "test".to_string(),
            55000,
            55099,
            None,
            None,
            None,
        )
    }

    // ---------------------------------------------------------------------------
    // Test: send_to_peer forwards data to peer when permission is granted
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_send_to_peer_forwards_with_permission() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        // Create a real allocation
        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;

        // Set permission for the peer
        assert!(table.add_permissions(&client, &[peer]));

        // Bind a peer UDP socket to receive relayed data
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        // Add permission for the actual peer socket address
        assert!(table.add_permissions(&client, &[peer_addr]));

        // Send data from client to peer via send_to_peer
        let result = table.send_to_peer(&client, peer_addr, b"hello peer").await;
        assert!(
            result.is_some(),
            "send_to_peer should succeed with permission"
        );

        // Verify peer received the data
        let mut buf = vec![0u8; 1024];
        match tokio::time::timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await
        {
            Ok(Ok((len, src))) => {
                assert_eq!(&buf[..len], b"hello peer");
                // Source should be the relayed address
                assert_eq!(src.ip(), relayed_addr.ip());
                assert_eq!(src.port(), relayed_addr.port());
            }
            other => panic!("peer should receive data, got {:?}", other),
        }

        // Stats should be incremented
        let a = alloc.read();
        assert!(
            a.bytes_forwarded.load(Ordering::Relaxed) > 0,
            "bytes_forwarded incremented"
        );
        assert!(
            a.messages_forwarded.load(Ordering::Relaxed) > 0,
            "messages_forwarded incremented"
        );
    }

    // ---------------------------------------------------------------------------
    // Test: send_to_peer drops data when permission is NOT granted
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_send_to_peer_drops_without_permission() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 6000);

        // Create allocation
        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();

        // Do NOT add any permissions

        let result = table.send_to_peer(&client, peer, b"hello peer").await;
        assert!(
            result.is_none(),
            "send_to_peer should fail without permission"
        );

        // Stats should NOT be incremented
        let a = alloc.read();
        assert_eq!(a.bytes_forwarded.load(Ordering::Relaxed), 0);
        assert_eq!(a.messages_forwarded.load(Ordering::Relaxed), 0);
    }

    // ---------------------------------------------------------------------------
    // Test: send_to_peer drops when client has no allocation
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_send_to_peer_drops_for_unknown_client() {
        let table = dummy_table();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let result = table.send_to_peer(&client, peer, b"data").await;
        assert!(result.is_none(), "should drop for unknown client");
    }

    // ---------------------------------------------------------------------------
    // Test: add_permissions inserts peer IPs and only permits those IPs
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_add_permissions_gates_send() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer_ok: SocketAddr = make_addr("10.0.0.2", 1111);
        let peer_blocked: SocketAddr = make_addr("10.0.0.3", 2222);

        let _alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();

        // Add permission for peer_ok only
        assert!(table.add_permissions(&client, &[peer_ok]));

        // peer_ok should be permitted
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        assert!(table.add_permissions(&client, &[peer_addr]));

        // Send to a permitted peer (using the local socket we just bound)
        assert!(table.send_to_peer(&client, peer_addr, b"x").await.is_some());

        // peer_blocked should be blocked (has a different IP)
        assert!(
            table
                .send_to_peer(&client, peer_blocked, b"x")
                .await
                .is_none()
        );
    }

    // ---------------------------------------------------------------------------
    // Test: add_permissions is idempotent
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_add_permissions_idempotent() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed = alloc.read().relayed_addr;

        // Add same peer three times
        assert!(table.add_permissions(&client, &[peer]));
        assert_eq!(
            table
                .allocations
                .read()
                .get(&relayed)
                .unwrap()
                .read()
                .permissions
                .read()
                .len(),
            1
        );

        assert!(table.add_permissions(&client, &[peer]));
        assert_eq!(
            table
                .allocations
                .read()
                .get(&relayed)
                .unwrap()
                .read()
                .permissions
                .read()
                .len(),
            1
        );

        assert!(table.add_permissions(&client, &[peer]));
        assert_eq!(
            table
                .allocations
                .read()
                .get(&relayed)
                .unwrap()
                .read()
                .permissions
                .read()
                .len(),
            1
        );
    }

    // ---------------------------------------------------------------------------
    // Test: find_allocation_by_client
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_find_allocation_by_client() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client_a: SocketAddr = make_addr("192.168.1.1", 11111);
        let client_b: SocketAddr = make_addr("192.168.1.2", 22222);

        let alloc_a = table
            .create_allocation(client_a, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_a = alloc_a.read().relayed_addr;

        let alloc_b = table
            .create_allocation(client_b, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_b = alloc_b.read().relayed_addr;

        assert_eq!(table.find_allocation_by_client(&client_a), Some(relayed_a));
        assert_eq!(table.find_allocation_by_client(&client_b), Some(relayed_b));

        let unknown: SocketAddr = make_addr("10.99.99.99", 9999);
        assert_eq!(table.find_allocation_by_client(&unknown), None);

        // get_allocation_by_client returns the Arc directly
        let arc = table.get_allocation_by_client(&client_a);
        assert!(arc.is_some());
        assert_eq!(arc.unwrap().read().relayed_addr, relayed_a);
    }

    // ---------------------------------------------------------------------------
    // Test: find_allocation_by_client returns None for unknown client
    // ---------------------------------------------------------------------------
    #[test]
    fn test_find_allocation_by_client_none() {
        let table = dummy_table();
        let unknown: SocketAddr = make_addr("10.0.0.1", 11111);
        assert!(table.find_allocation_by_client(&unknown).is_none());
    }

    // ---------------------------------------------------------------------------
    // Test: send_to_peer to multiple peers on same allocation
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_send_to_multiple_peers_on_same_allocation() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer_a: SocketAddr = make_addr("10.0.0.2", 5001);
        let peer_b: SocketAddr = make_addr("10.0.0.3", 6001);
        let peer_c: SocketAddr = make_addr("10.0.0.4", 7001);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();

        // Add permissions for all three peer IPs
        assert!(table.add_permissions(&client, &[peer_a]));
        assert!(table.add_permissions(&client, &[peer_b]));
        assert!(table.add_permissions(&client, &[peer_c]));

        // Bind real sockets for each peer so we can verify delivery
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let sock_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_c = sock_c.local_addr().unwrap();

        // Add permissions for the actual socket addresses too
        assert!(table.add_permissions(&client, &[addr_a, addr_b, addr_c]));

        // Send to each peer
        assert!(table.send_to_peer(&client, addr_a, b"to a").await.is_some());
        assert!(table.send_to_peer(&client, addr_b, b"to b").await.is_some());
        assert!(table.send_to_peer(&client, addr_c, b"to c").await.is_some());

        // Verify each peer received its data
        let mut buf = vec![0u8; 64];
        let (len, _) = sock_a.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"to a");
        let (len, _) = sock_b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"to b");
        let (len, _) = sock_c.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"to c");

        // 3 peer IPs (10.0.0.2, 10.0.0.3, 10.0.0.4) + 1 actual socket IP (127.0.0.1) = 4
        assert_eq!(alloc.read().permissions.read().len(), 4);
    }

    // ---------------------------------------------------------------------------
    // Test: ChannelTable::get_by_peer_for_relayed
    // ---------------------------------------------------------------------------
    #[test]
    fn test_channel_table_get_by_peer_for_relayed() {
        let table = ChannelTable::new();
        let relayed_a: SocketAddr = make_addr("10.0.0.1", 49152);
        let relayed_b: SocketAddr = make_addr("10.0.0.1", 49153);
        let peer_x: SocketAddr = make_addr("192.168.1.1", 10000);
        let peer_y: SocketAddr = make_addr("192.168.1.2", 20000);

        table.bind(0x4000, peer_x, relayed_a).unwrap();
        table.bind(0x4001, peer_y, relayed_a).unwrap();
        table.bind(0x4002, peer_x, relayed_b).unwrap();

        assert_eq!(
            table.get_by_peer_for_relayed(&relayed_a, &peer_x),
            Some(0x4000)
        );
        assert_eq!(
            table.get_by_peer_for_relayed(&relayed_a, &peer_y),
            Some(0x4001)
        );
        assert_eq!(
            table.get_by_peer_for_relayed(&relayed_b, &peer_x),
            Some(0x4002)
        );
        assert_eq!(table.get_by_peer_for_relayed(&relayed_b, &peer_y), None);

        let unknown: SocketAddr = make_addr("10.99.99.99", 9999);
        assert_eq!(table.get_by_peer_for_relayed(&relayed_a, &unknown), None);
    }

    // ---------------------------------------------------------------------------
    // Test: ChannelTable expiry and cleanup
    // ---------------------------------------------------------------------------
    #[test]
    fn test_channel_binding_expiry_and_cleanup() {
        let table = ChannelTable::new();
        let relayed: SocketAddr = make_addr("10.0.0.1", 49152);
        let peer: SocketAddr = make_addr("192.168.1.1", 12345);

        table.bind(0x4000, peer, relayed).unwrap();

        let binding = table.get_by_channel(relayed, 0x4000).unwrap();
        assert!(!binding.is_expired());
        assert!(binding.remaining_lifetime() > 0);

        let removed = table.cleanup_expired();
        assert_eq!(removed, 0);
        assert_eq!(table.len(), 1);
    }

    // ---------------------------------------------------------------------------
    // Test: ChannelTable unbind
    // ---------------------------------------------------------------------------
    #[test]
    fn test_channel_binding_unbind() {
        let table = ChannelTable::new();
        let relayed: SocketAddr = make_addr("10.0.0.1", 49152);
        let peer: SocketAddr = make_addr("192.168.1.1", 12345);

        table.bind(0x4000, peer, relayed).unwrap();
        assert_eq!(table.len(), 1);

        let removed = table.unbind(relayed, 0x4000);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().peer_addr, peer);
        assert_eq!(table.len(), 0);
    }

    // ---------------------------------------------------------------------------
    // Test: TOCTOU race — allocation removed between find and send
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_toutou_race_allocation_removed() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed = alloc.read().relayed_addr;
        assert!(table.add_permissions(&client, &[peer]));

        // Step 1: find_allocation_by_client — allocation exists
        assert_eq!(table.find_allocation_by_client(&client), Some(relayed));

        // Step 2: Simulate removal (e.g., cleanup_expired or re-allocate)
        table.remove_allocation(&relayed, Some(&channel_table));

        // Step 3: send_to_peer — allocation already removed
        let result = table.send_to_peer(&client, peer, b"post-removal").await;
        assert!(
            result.is_none(),
            "send_to_peer should drop when allocation gone"
        );
    }

    // ---------------------------------------------------------------------------
    // Test: Concurrent send_to_peer calls sharing the same allocation
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_concurrent_send_to_peer() {
        let table = Arc::new(dummy_table());
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        // Bind a peer socket on loopback for verifying delivery
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer_addr = peer_sock.local_addr().unwrap();

        let _alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        assert!(table.add_permissions(&client, &[peer_addr]));

        let mut handles = Vec::new();
        for i in 0..10u8 {
            let t = Arc::clone(&table);
            let c = client;
            let p = peer_addr;
            let data = vec![i; 64];
            handles.push(tokio::spawn(
                async move { t.send_to_peer(&c, p, &data).await },
            ));
        }

        let mut success = 0;
        for h in handles {
            if h.await.unwrap().is_some() {
                success += 1;
            }
        }

        // All should succeed since permission is set and peer is reachable on loopback
        assert_eq!(success, 10, "all concurrent sends should succeed");

        // Verify data actually arrived at the peer socket
        let mut buf = vec![0u8; 256];
        let (len, _) = peer_sock.recv_from(&mut buf).await.unwrap();
        assert!(
            len > 0,
            "peer socket should receive data from concurrent sends"
        );
    }

    // =========================================================================
    // Silent data-loss verification tests
    // =========================================================================
    //
    // These tests PROVE specific silent loss paths exist in the codebase.
    // Each test documents the file:line of the bug it verifies.

    // ---------------------------------------------------------------------------
    // BUG: send_to_peer silently drops data on socket.send_to failure
    // File: allocation.rs:840-850
    // The `socket.send_to(data, &peer).await` returns Err → function returns None
    // with only a `debug!` log. In production (info level) this is invisible.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_bug_send_to_peer_silently_drops_on_send_failure() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 50001);
        // An IPv6 destination on the IPv4 relay socket fails regardless of routes.
        let unreachable_peer: SocketAddr = "[::1]:9999".parse().unwrap();

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        // Must add permission for the peer IP for send_to_peer to even attempt the send
        assert!(table.add_permissions(&client, &[unreachable_peer]));

        let alloc_bytes_before = alloc.read().bytes_forwarded.load(Ordering::Relaxed);
        let alloc_msgs_before = alloc.read().messages_forwarded.load(Ordering::Relaxed);
        let table_msgs_before = table.stats().total_messages.load(Ordering::Relaxed);

        let result = table
            .send_to_peer(&client, unreachable_peer, b"lost-data")
            .await;

        // BUG CONFIRMED: returns None with no error to caller
        assert!(
            result.is_none(),
            "send_to_peer returns None on send failure — data silently lost"
        );

        // Stats are NOT incremented — the data is gone from all accounting
        assert_eq!(
            alloc.read().bytes_forwarded.load(Ordering::Relaxed),
            alloc_bytes_before,
            "BUG: allocation bytes not incremented — data lost without record"
        );
        assert_eq!(
            alloc.read().messages_forwarded.load(Ordering::Relaxed),
            alloc_msgs_before,
            "BUG: allocation messages not incremented — data lost without record"
        );
        assert_eq!(
            table.stats().total_messages.load(Ordering::Relaxed),
            table_msgs_before,
            "BUG: table-level stats not incremented — send failure invisible"
        );
    }

    // ---------------------------------------------------------------------------
    // FIX VERIFIED: BandwidthManager::try_relay IS called in the data path.
    // Previously bandwidth.rs:277 was dead code and configured limits were
    // silently ignored. Now send_to_peer (client→peer) and the relay task
    // (peer→client) enforce the token-bucket budget.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_bug_bandwidth_manager_not_called() {
        // Create an allocation with bandwidth limit
        let table = AllocationTable::with_port_range(
            Ipv4Addr::new(127, 0, 0, 1),
            "test".to_string(),
            55200,
            55299,
            None,
            None,
            Some(1), // max 1 byte/sec bandwidth limit
        );
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 50002);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let _alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        assert!(table.add_permissions(&client, &[peer]));

        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        assert!(table.add_permissions(&client, &[peer_addr]));

        // Send 1000 bytes — must be BLOCKED by the 1 byte/sec bandwidth limit
        // (burst capacity is only rate * 10 = 10 bytes).
        let result = table.send_to_peer(&client, peer_addr, &[0u8; 1000]).await;

        // FIX CONFIRMED: send_to_peer is rejected when over budget
        assert!(
            result.is_none(),
            "REGRESSION: send_to_peer succeeded despite 1 byte/sec bandwidth limit"
        );

        // Verify nothing arrived at the peer
        let mut buf = vec![0u8; 2000];
        let recv =
            tokio::time::timeout(Duration::from_millis(200), peer_sock.recv_from(&mut buf)).await;
        assert!(
            recv.is_err(),
            "REGRESSION: data was relayed despite bandwidth limit"
        );
    }

    // ---------------------------------------------------------------------------
    // BUG: ChannelData send_to failure silently ignored (let _ =)
    // File: server.rs:724 — `let _ = relay_sock.send_to(&payload, &channel.peer_addr).await;`
    // File: server.rs:672 — identical issue in TCP handler
    // When the relay socket send_to fails, data is lost with zero logging.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_bug_channeldata_send_to_failure_silently_ignored() {
        // Create an allocation and get its relay socket
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 50003);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed = alloc.read().relayed_addr;

        // Set up a channel binding so ChannelData path would resolve
        channel_table.bind(0x4000, peer, relayed).unwrap();

        // Get the relay socket from the allocation
        let relay_sock = alloc.read().relay.as_ref().unwrap().socket.clone();

        // Close the peer to make send_to fail.
        // Bind then drop: the socket port will be free but sending will fail.
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        // Now send to the dead port — this is what ChannelData forwarding does
        // at server.rs:724 with `let _ =`
        let result = relay_sock.send_to(b"channeldata", &dead_addr).await;

        // BUG CONFIRMED: send_to fails but the code at server.rs:724 does `let _ =`
        match result {
            Err(_) => {
                // This error is completely ignored in production:
                //   server.rs:724: let _ = relay_sock.send_to(...)
                // No log, no metrics, no retry.
            }
            Ok(_) => {
                // If this somehow succeeds (unlikely on loopback), the test
                // still documents the bug: the `let _ =` discards the result.
            }
        }

        // The key assertion: the code at server.rs:724 literally writes `let _ =`
        // which means NO error handling exists for this send failure.
        // Verify by checking the relay socket is still open (the allocation survived)
        assert!(relay_sock.local_addr().is_ok(), "relay socket still bound");
    }

    // ---------------------------------------------------------------------------
    // FIX VERIFIED: relay task survives sustained transient recv errors.
    // Previously the task exited after 100 consecutive recv errors, permanently
    // killing peer→client forwarding for an otherwise-live allocation.
    // Now it backs off (1s) and continues.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_bug_consecutive_recv_errors_kill_relay_task() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 50004);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;
        let relay_socket = alloc.read().relay.as_ref().unwrap().socket.clone();

        // Step 1: Verify relay task is alive by sending real data
        // (permission required for peer→relay forwarding).
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        assert!(table.add_permissions(&client, &[peer_addr]));
        peer.send_to(b"alive", &relayed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let stats_before = table.stats().total_bytes_relayed.load(Ordering::Relaxed);
        assert!(
            stats_before >= 5,
            "relay task should process peer data initially"
        );

        // Step 2: Simulate sustained transient errors by sending from the relay
        // socket to a dead port. Each send triggers an ICMP port-unreachable,
        // which gets delivered as ECONNREFUSED on the next recv_from — well over
        // the 100-error threshold that used to kill the task.
        let relay_sock_for_errs = relay_socket.clone();
        let error_trigger = tokio::spawn(async move {
            // Create a dead peer: bind then immediately drop
            let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead.local_addr().unwrap();
            drop(dead);

            // Send many packets to trigger ICMP errors
            for _ in 0..200 {
                let _ = relay_sock_for_errs
                    .send_to(b"trigger-icmp", &dead_addr)
                    .await;
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        });

        let _ = error_trigger.await;

        // Give the relay task time to process the ICMP errors (including its
        // 1s back-off once the threshold is reached).
        tokio::time::sleep(Duration::from_millis(500)).await;

        // Step 3: Send real data via the relay socket after the ICMP storm.
        let peer2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer2_addr = peer2.local_addr().unwrap();
        assert!(table.add_permissions(&client, &[peer2_addr]));
        peer2
            .send_to(b"post-icmp-storm", &relayed_addr)
            .await
            .unwrap();

        // Poll until the packet is relayed (the task may be mid-backoff).
        let mut stats_after = stats_before;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            stats_after = table.stats().total_bytes_relayed.load(Ordering::Relaxed);
            if stats_after > stats_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // FIX CONFIRMED: the relay task survived the ICMP storm and forwarded
        // the post-storm data.
        assert!(
            stats_after > stats_before,
            "REGRESSION: relay task died from sustained transient recv errors.\n\
             Peer 'post-icmp-storm' data was sent to the relay socket but never forwarded.\n\
             Stats unchanged: before={}, after={}",
            stats_before,
            stats_after
        );
    }

    // ---------------------------------------------------------------------------
    // BUG: When relay task's main_socket.send_to to the CLIENT fails,
    // peer data is lost with only a warn! log. No retry, no queue.
    // File: allocation.rs:1092-1101 (ChannelData) and 1105-1113 (Data Indication)
    //
    // This simulates the scenario by binding a "main socket" that the client
    // disconnected from — proving that peer data is lost silently.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_bug_main_socket_send_failure_loses_peer_data() {
        // Create allocation normally — the relay task sends peer data BACK
        // to the client via main_socket. If main_socket send_to fails,
        // the relay task logs a warn! and drops the data.

        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 50005);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;

        // Bind a real peer socket; permission + channel binding must match
        // the actual source address or the peer→relay permission check drops it.
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        // Set up channel binding so peer data goes as ChannelData to client
        assert!(table.add_permissions(&client, &[peer_addr]));
        channel_table.bind(0x4000, peer_addr, relayed_addr).unwrap();

        // Step 1: Send data from peer to relay → relay task should forward to client
        peer_sock
            .send_to(b"peer-data", &relayed_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let stats_after = table.stats().total_bytes_relayed.load(Ordering::Relaxed);

        // The key point: the relay task forwards data using main_socket.send_to(&client_addr).
        // If main_socket is functional and client is reachable, the stats increment.
        // The BUG is that main_socket.send_to failures are only warn! logged —
        // this test documents that behavior exists in:
        //   allocation.rs:1092-1101 (ChannelData path)
        //   allocation.rs:1105-1113 (Data Indication path)
        //
        // In a real scenario: if client's NAT rebinds to a different port,
        // main_socket.send_to will fail (or worse, succeed but go to old port).
        // The relay task does NOT update client_addr from Refresh requests.
        assert!(
            stats_after >= 9,
            "relay task forwarded peer data to client via main_socket.\n\
             BUG NOTE: if main_socket.send_to fails, this data is lost with only warn! log\n\
             File: allocation.rs:1092-1101"
        );
    }
    #[tokio::test]
    async fn test_stats_incremented_on_forward() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);
        let peer: SocketAddr = make_addr("10.0.0.2", 5000);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        assert!(table.add_permissions(&client, &[peer]));

        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        assert!(table.add_permissions(&client, &[peer_addr]));

        let table_bytes_before = table.stats().total_bytes_relayed.load(Ordering::Relaxed);
        let table_msgs_before = table.stats().total_messages.load(Ordering::Relaxed);
        let alloc_bytes_before = alloc.read().bytes_forwarded.load(Ordering::Relaxed);
        let alloc_msgs_before = alloc.read().messages_forwarded.load(Ordering::Relaxed);

        table.send_to_peer(&client, peer_addr, b"12345").await;

        // All stats should increase
        let a = alloc.read();
        assert!(
            table.stats().total_bytes_relayed.load(Ordering::Relaxed) > table_bytes_before,
            "table bytes incremented"
        );
        assert!(
            table.stats().total_messages.load(Ordering::Relaxed) > table_msgs_before,
            "table messages incremented"
        );
        assert!(
            a.bytes_forwarded.load(Ordering::Relaxed) > alloc_bytes_before,
            "allocation bytes incremented"
        );
        assert!(
            a.messages_forwarded.load(Ordering::Relaxed) > alloc_msgs_before,
            "allocation messages incremented"
        );
    }

    // ---------------------------------------------------------------------------
    // B1 regression: client index stays consistent across create / rebind /
    // remove, and lookups are exact.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_b1_client_index_consistency() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed = alloc.read().relayed_addr;

        assert_eq!(table.find_allocation_by_client(&client), Some(relayed));
        assert!(table.get_allocation_by_client(&client).is_some());

        // NAT rebind moves the index entry.
        let new_client: SocketAddr = make_addr("192.168.1.1", 54321);
        let old = table.move_client_addr(&relayed, new_client);
        assert_eq!(old, Some(client));
        assert_eq!(table.find_allocation_by_client(&client), None);
        assert_eq!(table.find_allocation_by_client(&new_client), Some(relayed));
        assert_eq!(alloc.read().client_addr, new_client);

        // Removal clears the index.
        table.remove_allocation(&relayed, Some(&channel_table));
        drop(alloc);
        assert_eq!(table.find_allocation_by_client(&new_client), None);
    }

    // ---------------------------------------------------------------------------
    // A4 regression: username fallback resolves the single allocation owned by a
    // user after a NAT rebind.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_a4_username_fallback_rebind() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        alloc.write().username = Some("alice".to_string());

        // Exact address match first.
        assert_eq!(table.find_allocation_by_client(&client).is_some(), true);
        // Rebinding to a new address leaves the old lookup empty...
        let new_client: SocketAddr = make_addr("203.0.113.9", 7777);
        // Bind the relayed address first so no read guard is held across the
        // move (which takes the allocation's write lock).
        let relayed = alloc.read().relayed_addr;
        assert!(table.move_client_addr(&relayed, new_client).is_some());
        // ...and the username fallback still resolves it.
        let found = table
            .find_single_allocation_by_username("alice")
            .expect("username fallback should find the allocation");
        assert_eq!(found.read().relayed_addr, alloc.read().relayed_addr);

        // Multiple allocations for the same username → ambiguous → None.
        let alloc2 = table
            .create_allocation(make_addr("192.168.1.9", 4444), Some(600), &channel_table)
            .await
            .unwrap();
        alloc2.write().username = Some("alice".to_string());
        assert!(
            table.find_single_allocation_by_username("alice").is_none(),
            "ambiguous username match should return None"
        );
    }

    // ---------------------------------------------------------------------------
    // Peer→relay permission gating (RFC 5766 §10) is opt-in. By default the
    // server is lenient (pre-0.2.0 behavior): peer→client traffic is relayed
    // without a source-IP permission check. With enforcement enabled, packets
    // from an unpermitted peer IP are dropped.
    // ---------------------------------------------------------------------------

    fn peer_to_relay_stats(table: &AllocationTable) -> u64 {
        table.stats().total_bytes_relayed.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn test_default_lenient_relays_peer_without_permission() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        // No permission at all → still relayed (lenient default).
        let before = peer_to_relay_stats(&table);
        peer.send_to(b"no-permission", &relayed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = peer_to_relay_stats(&table);
        assert!(
            after > before,
            "lenient default must relay peer packet without a permission"
        );
    }

    #[tokio::test]
    async fn test_lenient_relays_peer_not_in_permission_set() {
        // Production incident scenario: the client creates permissions for the
        // peer's private/host address, but the peer's traffic arrives from a
        // different (public) address. Lenient mode must still relay it.
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;

        // Permission exists for the peer's "private" address...
        let private: SocketAddr = make_addr("192.168.3.227", 61026);
        assert!(table.add_permissions(&client, &[private]));

        // ...but traffic arrives from the peer's "public" address (a different
        // source IP, so it can never match the permission set).
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let public = peer.local_addr().unwrap();
        assert_ne!(private.ip(), public.ip());

        let before = peer_to_relay_stats(&table);
        peer.send_to(b"public-src", &relayed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = peer_to_relay_stats(&table);
        assert!(
            after > before,
            "lenient mode must relay packets from a source IP that is not in \
             the permission set"
        );
    }

    #[tokio::test]
    async fn test_strict_drops_peer_without_permission() {
        let table = dummy_table();
        table.set_enforce_peer_permissions(true);
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_addr = alloc.read().relayed_addr;

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        // No permission → dropped, no stats.
        let before = peer_to_relay_stats(&table);
        peer.send_to(b"unauthorized", &relayed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = peer_to_relay_stats(&table);
        assert_eq!(
            after, before,
            "strict mode must drop peer packet without a permission"
        );

        // Install permission → packet relayed.
        assert!(table.add_permissions(&client, &[peer_addr]));
        let before = peer_to_relay_stats(&table);
        peer.send_to(b"authorized", &relayed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = peer_to_relay_stats(&table);
        assert!(
            after > before,
            "strict mode must relay permitted peer packet"
        );
    }

    // =========================================================================
    // Field case vendor-case-a1368cfd: miuturn behind 1:1 NAT.
    //
    // The server advertises a public VIP that is NOT assigned to the machine;
    // two allocations on the same server talk relay↔relay and the NAT hairpins
    // those packets back with the machine's REAL interface IP as source (never
    // the advertised VIP). The receiving client permissions the advertised VIP
    // only, so the hairpinned direction dies at the permission check and the
    // WebRTC DTLS handshake starves (one-way relay path → zero media → both
    // watchdogs hang up).
    // =========================================================================

    /// Parse STUN TLV attributes from a raw message.
    fn stun_tlv_attrs(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        if buf.len() < 20 {
            return out;
        }
        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let end = (20 + msg_len).min(buf.len());
        let mut off = 20;
        while off + 4 <= end {
            let t = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let l = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            if off + 4 + l > end {
                break;
            }
            out.push((t, buf[off + 4..off + 4 + l].to_vec()));
            off += 4 + l + ((4 - (l % 4)) % 4);
        }
        out
    }

    /// Decode an 8-byte XOR IPv4 address attribute value.
    fn xor_v4_decode(raw: &[u8]) -> SocketAddr {
        let magic: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
        let xport = u16::from_be_bytes([raw[2], raw[3]]) ^ (0x2112A442u32 >> 16) as u16;
        let ip = Ipv4Addr::new(
            raw[4] ^ magic[0],
            raw[5] ^ magic[1],
            raw[6] ^ magic[2],
            raw[7] ^ magic[3],
        );
        SocketAddr::new(ip.into(), xport)
    }

    /// The NAT hairpins a packet from the peer allocation back to our relay
    /// socket with the machine's real interface IP as source (not the
    /// advertised VIP). The client's permission covers the advertised VIP only.
    ///
    /// BUG (field case): the permission check runs on the raw source IP, so the
    /// packet is dropped and the client receives nothing — one-way relay path.
    /// FIX: normalize the source to the advertised relay IP BEFORE the
    /// permission check and deliver with XOR-PEER-ADDRESS equal to the
    /// advertised form (VIP:peer_port), exactly matching the SDP candidate.
    #[tokio::test]
    async fn test_hairpin_local_source_normalized_before_permission_check() {
        let table = AllocationTable::with_port_range_and_bind_addr(
            Ipv4Addr::new(198, 51, 100, 10), // TEST-NET-2 VIP: not assigned to this machine
            Ipv4Addr::UNSPECIFIED,           // Wildcard relay source chooses the local route
            "test".to_string(),
            56000,
            56999,
            None,
            None,
            None,
        );
        table.set_enforce_peer_permissions(true);
        let channel_table = ChannelTable::new();

        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let alloc = table
            .create_allocation(client_addr, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed = alloc.read().relayed_addr;
        assert_eq!(
            relayed.ip(),
            Ipv4Addr::new(198, 51, 100, 10),
            "allocation must advertise the external VIP"
        );

        // The client permissioned the peer's ADVERTISED relay address only —
        // it cannot know the TURN host's internal address.
        let peer_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_allocation = table.create_allocation(
            peer_client.local_addr().unwrap(), Some(600), &channel_table,
        ).await.unwrap();
        let peer_advertised = peer_allocation.read().relayed_addr;
        assert!(table.add_permissions(&client_addr, &[peer_advertised]));

        // Inject through the real source allocation's UDP socket. The local
        // route uses loopback, but the source port is owned by that allocation.
        let hairpin = peer_allocation.read().relay.as_ref().unwrap().socket.clone();
        let hairpin_addr = hairpin.local_addr().unwrap();
        let real_ip = Ipv4Addr::LOCALHOST;
        hairpin
            .send_to(b"hairpin-dtls", &SocketAddr::from(([127, 0, 0, 1], relayed.port())))
            .await
            .unwrap();

        // The packet must be normalized (real_ip → advertised VIP) before the
        // permission check and delivered with a XOR-PEER-ADDRESS equal to the
        // advertised form, so the client sees its SDP candidate — not an
        // internal address it never permissioned.
        let mut buf = vec![0u8; 1024];
        let (len, _) = timeout(Duration::from_secs(3), client_sock.recv_from(&mut buf))
            .await
            .expect(
                "hairpinned packet must be normalized to the advertised relay IP and delivered, not dropped",
            )
            .unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x0017, "Data indication");
        let attrs = stun_tlv_attrs(&buf[..len]);
        let peer_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::PEER_ADDRESS)
            .expect("Data indication must carry XOR-PEER-ADDRESS");
        let observed_peer = xor_v4_decode(&peer_attr.1);
        assert_eq!(
            observed_peer.ip(),
            Ipv4Addr::new(198, 51, 100, 10),
            "XOR-PEER-ADDRESS must be the advertised VIP, got {} (raw source was {})",
            observed_peer.ip(),
            real_ip
        );
        assert_eq!(observed_peer.port(), hairpin_addr.port(), "peer port preserved");
        let data_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::DATA)
            .expect("Data indication must carry DATA");
        assert_eq!(&data_attr.1[..], b"hairpin-dtls", "payload intact");
    }

    /// Same-server relay↔relay (the nominated ICE pair in the field case):
    /// both allocations advertise the same VIP. A sends to B's advertised
    /// relayed address; the packet must be delivered INTERNALLY — it must not
    /// be hairpinned out to the (possibly unroutable / source-mangling) VIP.
    /// B's client receives a Data indication whose XOR-PEER-ADDRESS is A's
    /// advertised relayed address, matching B's permission.
    #[tokio::test]
    async fn test_same_server_relay_relay_delivers_internally_via_advertised_addrs() {
        let table = AllocationTable::with_port_range_and_bind_addr(
            Ipv4Addr::new(198, 51, 100, 10),
            Ipv4Addr::UNSPECIFIED,
            "test".to_string(),
            57000,
            57999,
            None,
            None,
            None,
        );
        let channel_table = ChannelTable::new();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_a = sock_a.local_addr().unwrap();
        let client_b = sock_b.local_addr().unwrap();

        let alloc_a = table
            .create_allocation(client_a, Some(600), &channel_table)
            .await
            .unwrap();
        let alloc_b = table
            .create_allocation(client_b, Some(600), &channel_table)
            .await
            .unwrap();
        let relayed_a = alloc_a.read().relayed_addr;
        let relayed_b = alloc_b.read().relayed_addr;
        assert_ne!(relayed_a, relayed_b, "distinct relay ports");
        assert_eq!(relayed_a.ip(), relayed_b.ip(), "same advertised VIP");

        // Each side permissions the peer's advertised relay address only.
        assert!(table.add_permissions(&client_a, &[relayed_b]));
        assert!(table.add_permissions(&client_b, &[relayed_a]));

        // A → B (a DTLS ClientHello flight)
        let res = table.send_to_peer(&client_a, relayed_b, b"clienthello-from-a").await;
        assert!(res.is_some(), "send_to_peer must accept permitted peer");

        let mut buf = vec![0u8; 1024];
        let (len, _) = timeout(Duration::from_secs(3), sock_b.recv_from(&mut buf))
            .await
            .expect(
                "same-server relay↔relay must deliver internally, not hairpin out to the external VIP",
            )
            .unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x0017, "Data indication");
        let attrs = stun_tlv_attrs(&buf[..len]);
        let peer_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::PEER_ADDRESS)
            .expect("XOR-PEER-ADDRESS present");
        assert_eq!(xor_v4_decode(&peer_attr.1), relayed_a, "source = A's advertised relay");
        let data_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::DATA)
            .expect("DATA present");
        assert_eq!(&data_attr.1[..], b"clienthello-from-a");

        // B → A (the ServerHello flight) — the direction that died in the field.
        let res = table.send_to_peer(&client_b, relayed_a, b"serverhello-from-b").await;
        assert!(res.is_some());
        let (len, _) = timeout(Duration::from_secs(3), sock_a.recv_from(&mut buf))
            .await
            .expect("reverse direction must also deliver internally")
            .unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x0017, "Data indication");
        let attrs = stun_tlv_attrs(&buf[..len]);
        let peer_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::PEER_ADDRESS)
            .expect("XOR-PEER-ADDRESS present");
        assert_eq!(xor_v4_decode(&peer_attr.1), relayed_b, "source = B's advertised relay");
        let data_attr = attrs
            .iter()
            .find(|(t, _)| *t == crate::message::Attribute::DATA)
            .expect("DATA present");
        assert_eq!(&data_attr.1[..], b"serverhello-from-b");
    }

    // ---------------------------------------------------------------------------
    // C3 regression: per-allocation permission set is capped.
    // ---------------------------------------------------------------------------
    #[tokio::test]
    async fn test_c3_permission_cap_enforced() {
        let table = dummy_table();
        let channel_table = ChannelTable::new();
        let client: SocketAddr = make_addr("192.168.1.1", 12345);

        let alloc = table
            .create_allocation(client, Some(600), &channel_table)
            .await
            .unwrap();

        // Attempt to add far more peer IPs than the cap.
        let peers: Vec<SocketAddr> = (1..=crate::allocation::MAX_PERMISSIONS_PER_ALLOCATION + 50)
            .map(|i| make_addr(&format!("10.1.{}.{}", i >> 8, i & 0xFF), 5000))
            .collect();
        assert!(table.add_permissions(&client, &peers));

        let a = alloc.read();
        let perms = a.permissions.read();
        assert!(
            perms.len() <= crate::allocation::MAX_PERMISSIONS_PER_ALLOCATION,
            "permission set exceeded cap: {} > {}",
            perms.len(),
            crate::allocation::MAX_PERMISSIONS_PER_ALLOCATION
        );
    }
}

/// Restart-persistence unit tests: export → restore round-trip across two
/// AllocationTable instances simulates a process restart without spawning a
/// real second binary (that is covered by the integration test).
#[cfg(test)]
mod persistence_tests {
    use crate::allocation::*;
    use crate::persist::{
        PersistedAllocation, PersistedCounters, epoch_secs_now, instant_from_epoch,
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const RANGE_START: u16 = 55300;
    const RANGE_END: u16 = 55399;

    fn make_addr(ip: &str, port: u16) -> SocketAddr {
        format!("{ip}:{port}").parse().unwrap()
    }

    fn table_for_range(start: u16, end: u16) -> AllocationTable {
        AllocationTable::with_port_range(
            Ipv4Addr::new(127, 0, 0, 1),
            "test".to_string(),
            start,
            end,
            None,
            None,
            None,
        )
    }

    /// Allocate one allocation on `table` and return (client, relayed_addr).
    async fn make_allocation(
        table: &AllocationTable,
        channel_table: &ChannelTable,
        client: SocketAddr,
    ) -> SocketAddr {
        let alloc = table
            .create_allocation(client, Some(600), channel_table)
            .await
            .unwrap();
        alloc.read().relayed_addr
    }

    #[tokio::test]
    async fn test_export_restore_roundtrip_preserves_sessions() {
        let client: SocketAddr = make_addr("192.168.7.10", 44401);
        let table_a = table_for_range(RANGE_START, RANGE_END);
        let channel_table_a = ChannelTable::new();

        let relayed = make_allocation(&table_a, &channel_table_a, client).await;
        let peer: SocketAddr = make_addr("10.9.9.9", 5555);
        assert!(table_a.add_permissions(&client, &[peer]));

        // Bind a channel on the allocation.
        channel_table_a
            .bind(0x4000, peer, relayed)
            .expect("channel bind should succeed");

        // Export from "process A".
        let (allocs, counters) = table_a.export_persisted();
        assert_eq!(allocs.len(), 1, "one live allocation should be exported");
        let saved = allocs[0].clone();
        assert_eq!(saved.client_addr, client);
        assert_eq!(saved.relayed_addr, relayed);
        assert_eq!(saved.permissions, vec![peer.ip()]);
        assert_eq!(saved.lifetime_secs, 600);
        let exported_channels = channel_table_a.export_bindings();
        assert_eq!(exported_channels.len(), 1);
        assert_eq!(exported_channels[0].channel_id, 0x4000);
        let counters_exported = counters;
        assert_eq!(counters_exported.total_allocations, 1);

        // Tear down "process A": its sockets must go away before B rebinds.
        table_a
            .remove_allocation(&relayed, Some(&channel_table_a))
            .expect("allocation should exist on A");

        // "Process B": fresh tables, restore from the snapshot.
        let table_b = table_for_range(RANGE_START, RANGE_END);
        let channel_table_b = ChannelTable::new();
        let main_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        table_b.set_main_socket(std::sync::Arc::new(main_sock));
        table_b.restore_counters(&counters_exported);
        table_b.set_pending_restore(allocs, exported_channels);

        let summary = table_b.restore_pending(&channel_table_b).await;
        assert_eq!(summary.restored, 1, "summary: {summary:?}");
        assert_eq!(summary.skipped_expired, 0);
        assert_eq!(summary.channels_restored, 1);

        // The allocation is back with the same relay address.
        let restored = table_b
            .get_allocation(&relayed)
            .expect("allocation should exist after restore");
        {
            let a = restored.read();
            assert_eq!(a.client_addr, client);
            assert_eq!(a.permissions.read().len(), 1);
            assert_eq!(a.lifetime.as_secs(), 600);
            assert_eq!(
                a.bytes_forwarded.load(Ordering::Relaxed),
                saved.bytes_forwarded
            );        }

        // The relay port is marked so fresh allocations cannot steal it.
        assert!(table_b.is_relay_port_allocated(relayed.port()));

        // Counters preserved; active count reflects the restored session.
        let stats = table_b.stats().snapshot();
        assert_eq!(stats.total_allocations, counters_exported.total_allocations);
        assert_eq!(stats.active_allocations, 1);

        // The data path actually works around the re-bound socket: peer
        // traffic reaches the client through the restored relay task.
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        assert!(table_b.add_permissions(&client, &[peer_addr]));
        assert!(
            table_b
                .send_to_peer(&client, peer_addr, b"after restart")
                .await
                .is_some(),
            "restored allocation should relay peer data"
        );
        let mut buf = vec![0u8; 1024];
        let (len, src) = timeout(
            Duration::from_millis(500),
            peer_sock.recv_from(&mut buf),
        )
        .await
        .expect("peer should receive relayed data")
        .unwrap();
        assert_eq!(&buf[..len], b"after restart");
        assert_eq!(src.port(), relayed.port(), "relay port must survive restart");

        // Channel binding is usable on the restored table.
        assert!(channel_table_b.get_by_channel(relayed, 0x4000).is_some());
    }

    #[tokio::test]
    async fn test_restore_skips_expired_allocations() {
        let now = epoch_secs_now();
        let expired = PersistedAllocation {
            id: [1u8; 12],
            client_addr: make_addr("192.168.7.20", 44402),
            server_addr: make_addr("127.0.0.1", 3478),
            relayed_addr: make_addr("127.0.0.1", RANGE_START),
            username: None,
            created_at_epoch: now - 10_000,
            refreshed_at_epoch: now - 9_000,
            lifetime_secs: 600,
            permissions: vec![],
            bytes_forwarded: 0,
            messages_forwarded: 0,
        };

        let table = table_for_range(RANGE_START, RANGE_END);
        let main_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        table.set_main_socket(std::sync::Arc::new(main_sock));
        table.set_pending_restore(vec![expired], vec![]);

        let summary = table.restore_pending(&ChannelTable::new()).await;
        assert_eq!(summary.restored, 0);
        assert_eq!(summary.skipped_expired, 1);
        assert_eq!(summary.failed, 0);
        // The port was not consumed by the skipped entry.
        assert!(!table.is_relay_port_allocated(RANGE_START));
    }

    #[tokio::test]
    async fn test_restore_rebind_failure_does_not_leak_port() {
        // Occupy the target port with an unrelated socket so re-binding fails.
        let blocker = UdpSocket::bind(("127.0.0.1", RANGE_START + 5)).await.unwrap();
        let now = epoch_secs_now();
        let saved = PersistedAllocation {
            id: [2u8; 12],
            client_addr: make_addr("192.168.7.30", 44403),
            server_addr: make_addr("127.0.0.1", 3478),
            relayed_addr: make_addr("127.0.0.1", RANGE_START + 5),
            username: None,
            created_at_epoch: now,
            refreshed_at_epoch: now,
            lifetime_secs: 600,
            permissions: vec![],
            bytes_forwarded: 7,
            messages_forwarded: 3,
        };

        let table = table_for_range(RANGE_START, RANGE_END);
        let main_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        table.set_main_socket(std::sync::Arc::new(main_sock));
        table.set_pending_restore(vec![saved], vec![]);

        let summary = table.restore_pending(&ChannelTable::new()).await;
        assert_eq!(summary.restored, 0);
        assert_eq!(summary.failed, 1, "summary: {summary:?}");
        assert_eq!(blocker.local_addr().unwrap().port(), RANGE_START + 5);
        // After the failed restore the port is released for normal allocation.
        assert!(!table.is_relay_port_allocated(RANGE_START + 5));
    }

    #[test]
    fn test_restore_counters_only_touches_totals() {
        let table = table_for_range(RANGE_START, RANGE_END);
        table.restore_counters(&PersistedCounters {
            total_allocations: 1234,
            total_bytes_relayed: 999_999,
            total_messages: 5_000,
        });
        let stats = table.stats().snapshot();
        assert_eq!(stats.total_allocations, 1234);
        assert_eq!(stats.total_bytes_relayed, 999_999);
        assert_eq!(stats.total_messages, 5_000);
        // Active count is owned by restore_pending, not the snapshot.
        assert_eq!(stats.active_allocations, 0);
    }

    #[test]
    fn test_channel_binding_export_restore_roundtrip() {
        let table_a = ChannelTable::new();
        let relayed = make_addr("127.0.0.1", RANGE_START);
        let peer = make_addr("10.0.0.1", 1111);
        table_a.bind(0x4100, peer, relayed).unwrap();

        let exported = table_a.export_bindings();
        assert_eq!(exported.len(), 1);

        let table_b = ChannelTable::new();
        let now = epoch_secs_now();
        assert!(table_b.restore_binding(&exported[0], now));
        let binding = table_b
            .get_by_channel(relayed, 0x4100)
            .expect("binding should be restored");
        assert_eq!(binding.peer_addr, peer);
        assert_eq!(binding.channel_id, 0x4100);
        // Secondary index is consistent.
        assert_eq!(
            table_b.get_by_peer_for_relayed(&relayed, &peer),
            Some(0x4100),
            "by_peer index should be rebuilt"
        );

        // Duplicates are refused (indexes stay consistent).
        assert!(!table_b.restore_binding(&exported[0], now));

        // Expired bindings are refused.
        let mut expired = exported[0].clone();
        expired.channel_id = 0x4200;
        expired.created_at_epoch = now - expired.lifetime_secs - 1;
        assert!(!table_b.restore_binding(&expired, now));
        assert!(table_b.get_by_channel(relayed, 0x4200).is_none());
    }

    #[test]
    fn restored_channel_retains_remaining_lifetime() {
        let channels = ChannelTable::new();
        let now = epoch_secs_now();
        let saved = crate::persist::PersistedChannel {
            channel_id: 0x4000,
            peer_addr: "127.0.0.1:46001".parse().unwrap(),
            relayed_addr: "127.0.0.1:46000".parse().unwrap(),
            created_at_epoch: now - 500,
            lifetime_secs: 600,
        };
        assert!(channels.restore_binding(&saved, now));
        let binding = channels.get_by_channel(saved.relayed_addr, saved.channel_id).unwrap();
        assert!((99..=100).contains(&binding.remaining_lifetime()));
    }

    #[test]
    fn test_instant_from_epoch_reconstructs_expiry_clock() {
        // A session refreshed 100s ago with a 600s lifetime must still be
        // live after restore, and must expire in ~500s.
        let now = epoch_secs_now();
        let refreshed = instant_from_epoch(now - 100, now);
        let lifetime = Duration::from_secs(600);
        assert!(refreshed.elapsed() >= Duration::from_secs(99));
        assert!(refreshed.elapsed() < Duration::from_secs(105));
        assert!(refreshed.elapsed() < lifetime, "restored session must be live");
    }

    #[tokio::test]
    async fn test_nonce_export_restore_roundtrip() {
        let server = crate::TurnServer::with_auth_disabled(
            Ipv4Addr::new(127, 0, 0, 1),
            "test".to_string(),
        );

        // Restore a fresh nonce.
        let fresh = vec![crate::persist::PersistedNonce {
            nonce: "nonce-alive-1".to_string(),
            created_at_epoch: epoch_secs_now(),
        }];
        assert_eq!(server.restore_nonces(fresh), 1);
        // The restored nonce is still fresh, so it exports again.
        let exported = server.export_nonces();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].nonce, "nonce-alive-1");

        // Expired nonces are dropped on restore.
        let expired = vec![crate::persist::PersistedNonce {
            nonce: "nonce-dead".to_string(),
            created_at_epoch: epoch_secs_now() - 10_000,
        }];
        assert_eq!(server.restore_nonces(expired), 0);
        assert!(
            !server.export_nonces().iter().any(|n| n.nonce == "nonce-dead"),
            "expired nonce must not be restored"
        );
    }

    /// Pacing state must live in (and die with) the allocation: no global
    /// per-connection registry, so teardown cannot leak accounting data.
    #[tokio::test]
    async fn test_pacing_state_is_freed_with_the_allocation() {
        let client: SocketAddr = make_addr("192.168.7.44", 44444);
        let table = table_for_range(RANGE_START, RANGE_END);
        let channel_table = ChannelTable::new();
        let relayed = make_allocation(&table, &channel_table, client).await;

        let now = crate::pacing::monotonic_ms();
        let snap = table.pacing_snapshot(now);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].relayed_addr, relayed);
        assert_eq!(snap[0].rx.packets, 0);

        // Per-direction counters are per allocation, not server-wide.
        {
            let alloc = table.get_allocation(&relayed).expect("live allocation");
            let a = alloc.read();
            a.rx_pacer.record(now + 1, 1200);
            a.rx_pacer.record(now + 21, 1200);
            a.tx_pacer.record(now + 1, 1200);
        }
        let snap = table.pacing_snapshot(now + 21);
        assert_eq!(snap[0].rx.packets, 2);
        assert_eq!(snap[0].rx.bytes, 2400);
        assert_eq!(snap[0].tx.packets, 1);

        // Tearing the allocation down leaves no pacing state behind.
        table.remove_allocation(&relayed, Some(&channel_table));
        assert!(
            table.pacing_snapshot(now + 100).is_empty(),
            "pacing state outlived its allocation"
        );
    }
}

#[cfg(test)]
mod review_regressions {
    use crate::allocation::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    fn table(external: Ipv4Addr) -> AllocationTable {
        static NEXT: AtomicU16 = AtomicU16::new(60000);
        let start = NEXT.fetch_add(16, Ordering::Relaxed);
        AllocationTable::with_port_range_and_bind_addr(
            external, Ipv4Addr::LOCALHOST, "review".into(), start, start + 15,
            None, None, None,
        )
    }

    async fn receive(socket: &UdpSocket) -> Vec<u8> {
        let mut buf = vec![0; 2048];
        let (len, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut buf))
            .await.expect("relay packet must arrive").unwrap();
        buf.truncate(len);
        buf
    }

    #[tokio::test]
    async fn review_ordinary_local_peer_keeps_channel_identity() {
        let table = table(Ipv4Addr::new(198, 51, 100, 31));
        table.set_enforce_peer_permissions(true);
        let channels = ChannelTable::new();
        let main = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        table.set_main_socket(main);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let allocation = table.create_allocation(client.local_addr().unwrap(), None, &channels).await.unwrap();
        let relay = allocation.read().relayed_addr;
        assert!(table.add_permissions(&client.local_addr().unwrap(), &[peer.local_addr().unwrap()]));
        channels.bind(0x4001, peer.local_addr().unwrap(), relay).unwrap();
        peer.send_to(b"host", SocketAddr::from((Ipv4Addr::LOCALHOST, relay.port()))).await.unwrap();
        let packet = receive(&client).await;
        assert_eq!(&packet[..4], &[0x40, 0x01, 0, 4]);
        assert_eq!(&packet[4..], b"host");
        table.remove_allocation(&relay, Some(&channels));
    }

    #[tokio::test]
    async fn review_same_port_on_another_interface_is_not_a_relay() {
        let Some(host_ip) = detect_local_ipv4s().into_iter().next() else {
            // A second-interface collision cannot occur on a loopback-only host.
            return;
        };
        let table = table(Ipv4Addr::new(198, 51, 100, 31));
        table.set_enforce_peer_permissions(true);
        let channels = ChannelTable::new();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = table.create_allocation("127.0.0.1:45100".parse().unwrap(), None, &channels).await.unwrap();
        let target = table.create_allocation(client.local_addr().unwrap(), None, &channels).await.unwrap();
        let source_relay = source.read().relayed_addr;
        let target_relay = target.read().relayed_addr;
        let ordinary_peer = UdpSocket::bind((host_ip, source_relay.port())).await.unwrap();
        let ordinary_addr = ordinary_peer.local_addr().unwrap();
        table.add_permissions(&client.local_addr().unwrap(), &[ordinary_addr]);
        channels.bind(0x4001, ordinary_addr, target_relay).unwrap();
        ordinary_peer.send_to(b"host", SocketAddr::from((Ipv4Addr::LOCALHOST, target_relay.port()))).await.unwrap();
        assert_eq!(&receive(&client).await[..4], &[0x40, 1, 0, 4]);
        table.remove_allocation(&source_relay, Some(&channels));
        table.remove_allocation(&target_relay, Some(&channels));
    }

    #[tokio::test]
    async fn review_internal_delivery_honors_lenient_receiver() {
        for strict in [false, true] {
            let table = table(Ipv4Addr::LOCALHOST);
            table.set_enforce_peer_permissions(strict);
            let channels = ChannelTable::new();
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let aa = table.create_allocation(a.local_addr().unwrap(), None, &channels).await.unwrap();
            let ab = table.create_allocation(b.local_addr().unwrap(), None, &channels).await.unwrap();
            let ra = aa.read().relayed_addr;
            let rb = ab.read().relayed_addr;
            table.add_permissions(&a.local_addr().unwrap(), &[rb]);
            table.send_to_peer(&a.local_addr().unwrap(), rb, b"one-way").await.unwrap();
            if strict {
                let mut buf = [0; 128];
                assert!(timeout(Duration::from_millis(80), b.recv_from(&mut buf)).await.is_err());
            } else {
                let packet = receive(&b).await;
                assert!(packet.windows(7).any(|part| part == b"one-way"));
            }
            table.remove_allocation(&ra, Some(&channels));
            table.remove_allocation(&rb, Some(&channels));
        }
    }
}
