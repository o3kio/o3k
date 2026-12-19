use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn startup_admission_is_consumed_once() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let mut admission = Some(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    });

    assert!(run_startup_admission(&mut admission).await.is_ok());
    assert!(run_startup_admission(&mut admission).await.is_ok());

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(admission.is_none());
}

#[tokio::test]
async fn startup_admission_error_is_terminal() {
    let mut admission = Some(|| async { Err(AgentError::Protocol("denied".to_owned())) });

    let result = run_startup_admission(&mut admission).await;
    assert!(matches!(result, Err(AgentError::StartupAdmission(_))));
    assert!(
        result
            .as_ref()
            .err()
            .is_some_and(is_terminal_startup_admission_error)
    );
    assert!(admission.is_none());
}
