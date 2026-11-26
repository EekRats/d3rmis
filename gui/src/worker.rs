//! Runs one encrypt/decrypt job off the UI thread.

use d3rmis::{Control, Error, KdfParams, Progress, SecretBuf};
use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Jobs whose worker thread has not finished cleaning up. The signal
/// watcher only exits the process when this is zero. Incremented before the
/// worker can create any file.
pub static ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Starting,
    DerivingKey,
    Processing,
}

#[derive(Debug)]
pub enum Outcome {
    Done(PathBuf),
    Cancelled,
    Failed(String),
}

struct Shared {
    cancel: AtomicBool,
    phase: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
    outcome: Mutex<Option<Outcome>>,
}

pub struct Job {
    shared: Arc<Shared>,
    handle: Option<JoinHandle<()>>,
    pub encrypting: bool,
}

pub struct Request {
    pub encrypting: bool,
    pub input: PathBuf,
    pub output: PathBuf,
    pub keyfile: Option<PathBuf>,
    pub passphrase: SecretBuf,
    pub params: KdfParams,
}

impl Job {
    pub fn start(req: Request, ctx: egui::Context) -> Job {
        let shared = Arc::new(Shared {
            cancel: AtomicBool::new(false),
            phase: AtomicU8::new(0),
            done: AtomicU64::new(0),
            total: AtomicU64::new(1),
            outcome: Mutex::new(None),
        });
        let encrypting = req.encrypting;
        let s = shared.clone();
        ACTIVE.fetch_add(1, Ordering::SeqCst);
        let handle = std::thread::Builder::new()
            .name("d3rmis-worker".into())
            .spawn(move || {
                let outcome = run(&req, &s, &ctx);
                drop(req); // wipes the passphrase
                *s.outcome.lock().unwrap() = Some(outcome);
                ACTIVE.fetch_sub(1, Ordering::SeqCst);
                ctx.request_repaint();
            })
            .expect("spawn worker thread");
        Job { shared, handle: Some(handle), encrypting }
    }

    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::SeqCst);
    }

    pub fn cancelling(&self) -> bool {
        self.shared.cancel.load(Ordering::SeqCst)
    }

    pub fn phase(&self) -> Phase {
        match self.shared.phase.load(Ordering::Relaxed) {
            1 => Phase::DerivingKey,
            2 => Phase::Processing,
            _ => Phase::Starting,
        }
    }

    pub fn fraction(&self) -> f32 {
        let total = self.shared.total.load(Ordering::Relaxed).max(1);
        (self.shared.done.load(Ordering::Relaxed) as f64 / total as f64) as f32
    }

    /// The outcome once the worker has finished (joins the thread).
    pub fn poll(&mut self) -> Option<Outcome> {
        let outcome = self.shared.outcome.lock().unwrap().take()?;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        Some(outcome)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
        if let Some(h) = self.handle.take() {
            let _ = h.join(); // let Drop guards remove partial output
        }
    }
}

fn run(req: &Request, s: &Shared, ctx: &egui::Context) -> Outcome {
    let progress = |p: Progress| {
        match p {
            Progress::DerivingKey => s.phase.store(1, Ordering::Relaxed),
            Progress::Processing { done, total } => {
                s.total.store(total, Ordering::Relaxed);
                s.done.store(done, Ordering::Relaxed);
                s.phase.store(2, Ordering::Relaxed);
            }
        }
        ctx.request_repaint();
    };
    let ctl = Control { cancel: Some(&s.cancel), progress: Some(&progress) };
    let result = (|| {
        let kf = req.keyfile.as_deref().map(d3rmis::keyfile_digest).transpose()?;
        let pass = req.passphrase.as_ref();
        if req.encrypting {
            d3rmis::encrypt_file_ctl(&req.input, &req.output, pass, &req.params, kf.as_ref(), false, ctl)
        } else {
            d3rmis::decrypt_file_ctl(&req.input, &req.output, pass, &req.params, kf.as_ref(), false, ctl)
        }
    })();
    match result {
        Ok(()) => Outcome::Done(req.output.clone()),
        Err(Error::Interrupted) => Outcome::Cancelled,
        Err(Error::Msg(m)) => Outcome::Failed(m),
    }
}
