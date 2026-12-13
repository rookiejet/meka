use std::time::Duration;

use meka_base::permission::Permission;
use meka_provider::{ToolDefinition, mock::MockProvider};

use super::*;
use crate::{dispatch::ResolvedCall, testing::build_test_agent};

/// A tool whose call detaches and whose run ends at once, needing `level`.
struct Fixture {
    level: Permission,
}

#[async_trait]
impl meka_tools::Tool for Fixture {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "run_fixture".to_string(),
            description: "fixture".to_string(),
            parameters: serde_json::json!({"type": "object", "properties": {}}),
            ..Default::default()
        }
    }

    fn required_permission(&self) -> Permission {
        self.level
    }

    async fn execute(
        &self,
        _input: serde_json::Value,
        _context: meka_tools::ToolContext,
    ) -> meka_base::error::Result<meka_tools::ToolOutput> {
        Ok(meka_tools::ToolOutput::text("done".to_string(), false))
    }
}

/// An agent on `store` whose one tool needs `level`, with a ceiling of one background call and a
/// session of its own.
async fn agent_with(store: &Store, level: Permission) -> (Agent, Uuid) {
    let registry = meka_tools::ToolRegistry::for_test(vec![Arc::new(
        meka_tools::DetachableForTest(Arc::new(Fixture { level })),
    )]);
    let mut agent = build_test_agent(Arc::new(MockProvider::from_rounds(vec![])), registry, store);
    agent.enable_background_for_test(1);
    let session = store
        .create_session(None, "test-profile".to_string())
        .await
        .expect("a session");
    agent.cells.session_id.set(session);
    (agent, session)
}

/// The fixture's call, sent to the background.
async fn detach(agent: &Agent) -> meka_tools::ToolOutput {
    agent
        .resolve_and_execute_tool(
            ResolvedCall {
                tool_call_id: "call-1",
                name: "run_fixture",
                input: &serde_json::json!({"background": true}),
                unparsed: None,
            },
            &[],
            &meka_provider::Attribution::default(),
            CancellationToken::new(),
        )
        .await
}

/// A run whose row a stop recorded before its start was claimed never runs its work: the claim
/// is the serialization point, so the row the stop moved to `stopping` ends as the stop's, and
/// the work's side effects never happen. The stop is recorded before the run is handed over, so
/// the race has one winner by construction.
#[tokio::test]
async fn a_run_a_stop_recorded_first_never_starts_its_work() {
    use meka_tools::Detachable as _;

    let store = Store::for_test().await;
    let session = store
        .create_session(None, "test-profile".to_string())
        .await
        .expect("a session");
    let tool = Arc::new(meka_tools::DetachableForTest(Arc::new(Fixture {
        level: Permission::Read,
    })));
    let context = meka_tools::ToolContext::for_test(CancellationToken::new());
    let meka_tools::Started::Running(work) = tool
        .start(serde_json::json!({}), &context)
        .await
        .expect("started")
    else {
        panic!("the fixture's start leaves work to run");
    };
    let task = meka_base::task::BackgroundTask {
        id: Uuid::new_v4().to_string(),
        session_id: session,
        tool: <dyn meka_tools::Tool>::definition(&*tool).name,
        label: "fixture".to_string(),
        status: meka_base::task::TaskStatus::Running,
        outcome: None,
        scratchpad_entry: None,
        started_at: store.clock().now(),
        finished_at: None,
        announced_at: None,
        delivered_at: None,
        subagent_id: None,
    };
    let background = store.background_store();
    background
        .start_background_task(&task)
        .await
        .expect("row recorded");
    background
        .request_stop_background_tasks(vec![task.id.clone()])
        .await
        .expect("stop recorded first");

    let run = Run {
        task: task.clone(),
        tool,
        work,
        context,
        store: store.clone(),
        requested_entry: None,
        inherited_names: Vec::new(),
    };
    run.finish(|is_error| async move {
        if is_error {
            meka_base::task::TaskStatus::Canceled
        } else {
            meka_base::task::TaskStatus::Completed
        }
    })
    .await;

    let row = background
        .background_task_by_id(&task.id)
        .await
        .expect("read")
        .expect("row");
    assert_eq!(row.status, meka_base::task::TaskStatus::Canceled);
    let outcome = row.outcome.as_deref().unwrap_or_default();
    assert!(
        outcome.contains("before the work began"),
        "a run that never started says so: {outcome}"
    );
    assert!(
        !outcome.contains("done"),
        "the work never ran, so its output is nowhere: {outcome}"
    );
}

/// A detached call is admitted against the slots its session's calls hold before anyone is asked
/// to approve it: at a full ceiling, the prompt would put a question whose yes could not start
/// the call.
#[tokio::test]
async fn a_detached_call_past_the_ceiling_is_refused_before_approval_is_asked() {
    let store = Store::for_test().await;
    let (mut agent, session) = agent_with(&store, Permission::Workspace).await;
    let recorder = Arc::new(meka_base::ports::testing::Recorder::new());
    agent.cells.record_for_test(&recorder);
    // Above the level (`read`) with the switch on, so the call would be asked about.
    agent.cells.permission.set_approvals(true);
    assert!(
        agent
            .background_tasks()
            .try_reserve(
                "an earlier call".to_string(),
                session,
                CancellationToken::new(),
                1
            )
            .await,
        "the one slot there is"
    );

    let output = detach(&agent).await;
    let body = output.text_content();
    assert!(output.is_error, "{body}");
    assert!(body.contains("which is the limit"), "{body}");
    assert!(
        recorder.permission_requests().is_empty(),
        "nobody is asked to approve a call the ceiling refuses anyway: {:?}",
        recorder.permission_requests()
    );
}

/// A run hands its slot back when it ends, so the ceiling admits as many calls after it as before.
/// Waited for on the count itself rather than through `wait_all_for_test` or
/// `wait_for_session_for_test`, which hand back the slot of a run they joined themselves.
#[tokio::test]
async fn a_run_hands_its_slot_back_when_it_ends() {
    let store = Store::for_test().await;
    let (agent, session) = agent_with(&store, Permission::Read).await;

    let started = detach(&agent).await;
    assert!(!started.is_error, "{}", started.text_content());
    let handed_back = tokio::time::timeout(Duration::from_secs(30), async {
        while agent.background_tasks().running_count(session).await > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        handed_back.is_ok(),
        "a run that ended still holds its slot, so the ceiling shrinks for the session's lifetime"
    );

    let again = detach(&agent).await;
    assert!(!again.is_error, "{}", again.text_content());
}

/// A call whose task row cannot be written fails as an inline call's would and hands its slot
/// back: a failed start leaves the ceiling where it was.
#[tokio::test]
async fn a_call_whose_row_cannot_be_written_hands_its_slot_back() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("meka.db");
    let store = Store::open(
        &path,
        &Default::default(),
        meka_base::clock::Clock::system(),
    )
    .await
    .expect("open");
    let (agent, session) = agent_with(&store, Permission::Read).await;
    rusqlite::Connection::open(&path)
        .expect("second connection")
        .execute_batch(
            "CREATE TRIGGER refused_start BEFORE INSERT ON background_tasks \
             BEGIN SELECT RAISE(FAIL, 'injected store failure'); END;",
        )
        .expect("install the trigger");

    let output = detach(&agent).await;
    let body = output.text_content();
    assert!(output.is_error, "{body}");
    assert!(
        body.contains("could not record the background task"),
        "{body}"
    );
    assert_eq!(
        agent.background_tasks().running_count(session).await,
        0,
        "a call that never started keeps no slot"
    );
}
