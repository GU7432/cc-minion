//! The agent's job table. Every command is a job with a number, and its recent output is
//! kept in memory, so that others can look at it while it runs and for a while after
//! (`minion ps`, `logs`, `watch`). Nothing is written to disk.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{broadcast, watch};

use crate::wire::{self, JobInfo, JobState, Stream};

/// Output kept per job; older output is dropped.
pub const KEEP_BYTES: usize = 1 << 20;
/// Ended jobs are forgotten after this long...
pub const KEEP_ENDED: Duration = Duration::from_secs(30 * 60);
/// ...or once more than this many have ended.
const ENDED_MAX: usize = 64;
/// Events a slow watcher may fall behind by before it misses some.
const EVENTS: usize = 256;

pub struct Jobs {
    inner: Mutex<Inner>,
    events: broadcast::Sender<Event>,
}

struct Inner {
    next: u64,
    jobs: BTreeMap<u64, Arc<Job>>,
}

pub struct Job {
    pub id: u64,
    pub cmd: String,
    pub detached: bool,
    pub tty: bool,
    started: Instant,
    state: Mutex<State>,
    done: watch::Sender<bool>,
    kill: watch::Sender<bool>,
    events: broadcast::Sender<Event>,
}

struct State {
    chunks: VecDeque<Chunk>,
    kept: usize,
    /// Bytes of output so far: the offset of the next one.
    end: u64,
    ended: Option<(JobState, Instant)>,
}

#[derive(Clone)]
pub struct Chunk {
    /// Position of the first byte in the job's output.
    pub offset: u64,
    pub stream: Stream,
    pub data: Arc<[u8]>,
}

/// What watchers hear. Events of a job are sent while its state is locked, so they are in
/// order and agree with what `Job::view` returns.
#[derive(Clone)]
pub enum Event {
    Start(Arc<Job>),
    Output { job: u64, chunk: Chunk },
    End(Arc<Job>),
}

/// A job's kept output from some position on.
pub struct View {
    pub chunks: Vec<Chunk>,
    /// Where the output continues.
    pub next: u64,
    /// Bytes between the asked position and the first kept one.
    pub dropped: u64,
    pub ended: bool,
}

impl Jobs {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner { next: 1, jobs: BTreeMap::new() }),
            events: broadcast::channel(EVENTS).0,
        }
    }

    pub fn create(&self, cmd: String, detached: bool, tty: bool) -> Arc<Job> {
        let mut inner = self.inner.lock().unwrap();
        inner.prune();
        let id = inner.next;
        inner.next += 1;
        let job = Arc::new(Job {
            id,
            cmd,
            detached,
            tty,
            started: Instant::now(),
            state: Mutex::new(State { chunks: VecDeque::new(), kept: 0, end: 0, ended: None }),
            done: watch::channel(false).0,
            kill: watch::channel(false).0,
            events: self.events.clone(),
        });
        inner.jobs.insert(id, job.clone());
        let _ = self.events.send(Event::Start(job.clone()));
        job
    }

    pub fn get(&self, id: u64) -> Option<Arc<Job>> {
        let mut inner = self.inner.lock().unwrap();
        inner.prune();
        inner.jobs.get(&id).cloned()
    }

    /// Oldest first.
    pub fn all(&self) -> Vec<Arc<Job>> {
        let mut inner = self.inner.lock().unwrap();
        inner.prune();
        inner.jobs.values().cloned().collect()
    }

    /// Subscribe before looking at the jobs, so nothing falls between the two.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }
}

impl Inner {
    fn prune(&mut self) {
        let now = Instant::now();
        self.jobs.retain(|_, j| j.ended_at().is_none_or(|at| now - at < KEEP_ENDED));
        let ended: Vec<u64> = self.jobs.values().filter(|j| j.ended_at().is_some()).map(|j| j.id).collect();
        for id in &ended[..ended.len().saturating_sub(ENDED_MAX)] {
            self.jobs.remove(id);
        }
    }
}

impl Job {
    pub fn append(&self, stream: Stream, data: &[u8]) {
        let mut st = self.state.lock().unwrap();
        let chunk = Chunk { offset: st.end, stream, data: Arc::from(data) };
        st.end += data.len() as u64;
        st.kept += data.len();
        st.chunks.push_back(chunk.clone());
        while st.kept > KEEP_BYTES && st.chunks.len() > 1 {
            let old = st.chunks.pop_front().unwrap();
            st.kept -= old.data.len();
        }
        let _ = self.events.send(Event::Output { job: self.id, chunk });
    }

    pub fn finish(self: &Arc<Self>, state: JobState) {
        {
            let mut st = self.state.lock().unwrap();
            st.ended = Some((state, Instant::now()));
            let _ = self.events.send(Event::End(self.clone()));
        }
        self.done.send_replace(true);
    }

    fn ended_at(&self) -> Option<Instant> {
        self.state.lock().unwrap().ended.as_ref().map(|e| e.1)
    }

    /// Ask the job's runner to stop it; false if it has already ended.
    pub fn kill(&self) -> bool {
        if self.ended_at().is_some() {
            return false;
        }
        self.kill.send_replace(true);
        true
    }

    /// Becomes true when someone asks to stop the job.
    pub fn kill_requested(&self) -> watch::Receiver<bool> {
        self.kill.subscribe()
    }

    /// Wait until the job has ended, at most `limit`.
    pub async fn wait_done(&self, limit: Duration) {
        let mut done = self.done.subscribe();
        let _ = tokio::time::timeout(limit, async { done.wait_for(|d| *d).await.is_ok() }).await;
    }

    pub fn view(&self, since: Option<u64>) -> View {
        let st = self.state.lock().unwrap();
        let first = st.chunks.front().map_or(st.end, |c| c.offset);
        let since = since.unwrap_or(0).min(st.end);
        let chunks = st
            .chunks
            .iter()
            .filter(|c| c.offset + c.data.len() as u64 > since)
            .map(|c| match since.checked_sub(c.offset) {
                Some(skip @ 1..) => {
                    Chunk { offset: since, stream: c.stream, data: Arc::from(&c.data[skip as usize..]) }
                }
                _ => c.clone(),
            })
            .collect();
        View { chunks, next: st.end, dropped: first.saturating_sub(since), ended: st.ended.is_some() }
    }

    pub fn info(&self) -> JobInfo {
        let st = self.state.lock().unwrap();
        let (state, ran) = match &st.ended {
            Some((s, at)) => (s.clone(), *at - self.started),
            None => (JobState::Running, self.started.elapsed()),
        };
        JobInfo {
            id: self.id,
            cmd: self.cmd.clone(),
            detached: self.detached,
            tty: self.tty,
            secs: ran.as_secs(),
            bytes: st.end,
            state,
            last_line: last_line(&st.chunks),
        }
    }
}

fn last_line(chunks: &VecDeque<Chunk>) -> String {
    let mut tail = Vec::new();
    for c in chunks.iter().rev() {
        tail.splice(0..0, c.data.iter().copied());
        if tail.len() >= 4096 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&tail);
    text.split(['\n', '\r'])
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(|l| wire::clean(l, 200))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ExitStatus;

    fn bytes(v: &View) -> Vec<u8> {
        v.chunks.iter().flat_map(|c| c.data.iter().copied()).collect()
    }

    #[test]
    fn output_since_and_dropped() {
        let jobs = Jobs::new();
        let job = jobs.create("x".into(), false, false);
        job.append(Stream::Stdout, b"hello ");
        job.append(Stream::Stderr, b"world\n");
        let v = job.view(None);
        assert_eq!((bytes(&v), v.next, v.dropped, v.ended), (b"hello world\n".to_vec(), 12, 0, false));
        let v = job.view(Some(3));
        assert_eq!(bytes(&v), b"lo world\n");
        assert_eq!(v.chunks[0].offset, 3);
        assert!(job.view(Some(12)).chunks.is_empty());
        assert!(job.view(Some(99)).chunks.is_empty());
        assert_eq!(job.info().last_line, "hello world");

        // Old output goes once more than KEEP_BYTES are kept.
        let big = vec![b'a'; wire::CHUNK];
        for _ in 0..(KEEP_BYTES / wire::CHUNK + 1) {
            job.append(Stream::Stdout, &big);
        }
        let v = job.view(Some(5));
        assert!(v.dropped > 0);
        assert_eq!(v.chunks[0].offset, 5 + v.dropped);
        assert_eq!(v.next, 12 + (KEEP_BYTES + wire::CHUNK) as u64);
    }

    #[tokio::test]
    async fn kill_finish_and_events() {
        let jobs = Jobs::new();
        let mut events = jobs.subscribe();
        let job = jobs.create("x".into(), true, false);
        assert!(matches!(events.recv().await.unwrap(), Event::Start(j) if j.id == job.id));
        let mut kill = job.kill_requested();
        assert!(job.kill());
        assert!(*kill.wait_for(|k| *k).await.unwrap());
        let status = ExitStatus { code: None, signal: Some(15), timed_out: false, killed: true };
        job.finish(JobState::Exited { status });
        job.wait_done(Duration::from_secs(1)).await;
        assert!(matches!(events.recv().await.unwrap(), Event::End(_)));
        assert!(!job.kill());
        assert!(matches!(job.info().state, JobState::Exited { .. }));
        assert_eq!(jobs.all().len(), 1);
        assert!(jobs.get(job.id + 1).is_none());
    }
}
