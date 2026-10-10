//! Starts, kills and restarts devnet processes.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use crate::config::{Devnet, Node};

pub struct Supervisor {
    d: Devnet,
    exe: PathBuf,
    children: Mutex<BTreeMap<Node, Child>>,
}

impl Supervisor {
    pub fn new(d: Devnet, exe: PathBuf) -> Self {
        Supervisor {
            d,
            exe,
            children: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn start(&self, n: Node) -> io::Result<()> {
        let mut ch = self.children.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = ch.get_mut(&n)
            && c.try_wait()?.is_none()
        {
            return Ok(());
        }
        std::fs::create_dir_all(&self.d.data_dir)?;
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.d.data_dir.join(format!("{n}.log")))?;
        let child = Command::new(&self.exe)
            .args([
                "node",
                "--role",
                &n.to_string(),
                "--data",
                &self.d.data_dir.to_string_lossy(),
                "--base-port",
                &self.d.base_port.to_string(),
                "--seed",
                &self.d.seed.to_string(),
                "--snapshot-every",
                &self.d.snapshot_every.to_string(),
                "--custodians",
                &self.d.custodians.to_string(),
                "--epoch-ms",
                &self.d.epoch_ms.to_string(),
                "--custody-window-ms",
                &self.d.custody_window_ms.to_string(),
                "--grace-ms",
                &self.d.grace_ms.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        ch.insert(n, child);
        Ok(())
    }

    pub fn start_all(&self) -> io::Result<()> {
        for n in self.d.nodes() {
            self.start(n)?;
        }
        Ok(())
    }

    /// SIGKILL: no cleanup, no flushing.
    pub fn kill(&self, n: Node) -> io::Result<()> {
        let mut ch = self.children.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut c) = ch.remove(&n) {
            c.kill()?;
            c.wait()?;
        }
        Ok(())
    }

    pub fn restart(&self, n: Node) -> io::Result<()> {
        self.kill(n)?;
        self.start(n)
    }

    pub fn alive(&self, n: Node) -> bool {
        let mut ch = self.children.lock().unwrap_or_else(|e| e.into_inner());
        ch.get_mut(&n).is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    pub fn pid(&self, n: Node) -> Option<u32> {
        let ch = self.children.lock().unwrap_or_else(|e| e.into_inner());
        ch.get(&n).map(|c| c.id())
    }

    pub fn stop_all(&self) {
        let nodes: Vec<Node> = self
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for n in nodes {
            let _ = self.kill(n);
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}
