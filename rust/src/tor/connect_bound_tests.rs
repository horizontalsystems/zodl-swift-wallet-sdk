use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use super::{
    BoundedRetryError, CONNECT_ATTEMPT_TIMEOUT, CONNECT_ATTEMPTS, SubmissionRuntime,
    TOR_CONNECT_TIMEOUT, client_timeouts, run_lwd, with_bounded_retry,
};

type Result<T> = std::result::Result<T, BoundedRetryError<std::io::Error>>;

#[tokio::test]
async fn a_failed_attempt_is_retried_once() {
    let calls = AtomicU32::new(0);
    let result = with_bounded_retry(CONNECT_ATTEMPTS, Duration::from_secs(5), "t", |n| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 1 {
                Err(std::io::Error::other("bad circuit"))
            } else {
                Ok(n)
            }
        }
    })
    .await;
    assert_eq!(result.unwrap(), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_success_stops_at_once() {
    let calls = AtomicU32::new(0);
    let result = with_bounded_retry(3, Duration::from_secs(5), "t", |n| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move { Ok::<_, std::io::Error>(n) }
    })
    .await;
    assert_eq!(result.unwrap(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_stuck_attempt_is_cut_and_the_total_is_bounded() {
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let result: Result<()> =
        with_bounded_retry(CONNECT_ATTEMPTS, Duration::from_millis(200), "t", |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending()
        })
        .await;
    let took = started.elapsed();
    assert!(matches!(
        result,
        Err(BoundedRetryError::TimedOut { what: "t", .. })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), CONNECT_ATTEMPTS);
    assert!(took >= Duration::from_millis(400), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test]
async fn the_last_error_is_returned_and_names_no_endpoint() {
    let result: Result<()> = with_bounded_retry(
        CONNECT_ATTEMPTS,
        Duration::from_secs(5),
        "connect",
        |n| async move { Err(std::io::Error::other(format!("failure {n}"))) },
    )
    .await;
    assert_eq!(result.unwrap_err().to_string(), "failure 2");
}

/// A submission's own deadline still bounds the retries: the second attempt does not get a fresh
/// budget of its own.
#[test]
fn a_submission_deadline_bounds_the_retries() {
    let submission = SubmissionRuntime::new(300).unwrap();
    // As in `TorRuntime::create`: the runtime's TLS needs the process-wide provider first.
    let _ = crate::ohttp_engine::install_tls_provider();
    let runtime = tor_rtcompat::PreferredRuntime::create().unwrap();
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let result: anyhow::Result<()> = run_lwd(&runtime, Some(&submission), async {
        let retried: Result<()> =
            with_bounded_retry(CONNECT_ATTEMPTS, Duration::from_secs(10), "t", |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                std::future::pending()
            })
            .await;
        Ok(retried?)
    });
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn the_worst_case_connect_is_bounded() {
    assert_eq!(TOR_CONNECT_TIMEOUT, Duration::from_secs(15));
    assert_eq!(CONNECT_ATTEMPTS, 2);
    assert!(CONNECT_ATTEMPT_TIMEOUT * CONNECT_ATTEMPTS <= Duration::from_secs(40));
}

#[test]
fn the_client_timeouts_bound_the_connect_only() {
    // Timeouts has no getters; its Debug output is the only view of the values.
    let timeouts = format!("{:?}", client_timeouts());
    assert!(timeouts.contains("connect: 15s"), "{timeouts}");
    assert!(timeouts.contains("request: 60s"), "{timeouts}");
    assert!(timeouts.contains("response_body: 60s"), "{timeouts}");
}
