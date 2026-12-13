use super::*;

/// An open status is not terminal: a `stopping` row is out of every delivery pool and still
/// counted as running, and a stop request has to be distinguished from the `running` it came from
/// or the row would read as if nothing had been asked of it.
#[test]
fn a_stop_request_is_open_and_only_a_terminal_status_wakes_a_host() {
    assert!(!TaskStatus::Stopping.is_terminal());
    assert!(!TaskStatus::Running.is_terminal());
    assert!(!TaskStatus::Stopping.wakes_a_host());
    for status in [
        TaskStatus::Completed,
        TaskStatus::Failed,
        TaskStatus::Interrupted,
    ] {
        assert!(status.is_terminal());
        assert!(status.wakes_a_host());
    }
    assert!(TaskStatus::Canceled.is_terminal());
    assert!(!TaskStatus::Canceled.wakes_a_host());
}

/// A stopping row is one of the status names a filter or an HTTP view may name, but it stays open
/// and keeps its own headline until the work's result lands.
#[test]
fn a_stop_request_keeps_its_spelling_and_headline() {
    assert_eq!(TaskStatus::Stopping.name(), "stopping");
    assert_eq!(TaskStatus::Stopping.headline(), "is stopping");
    assert_eq!("stopping".parse::<TaskStatus>(), Ok(TaskStatus::Stopping));
    assert_eq!(TaskStatus::ALL.len(), 6);
}
