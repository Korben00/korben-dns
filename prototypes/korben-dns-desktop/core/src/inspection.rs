use crate::{now, os, preferences::Lan, Paths, Result};
use serde_json::{json, Value};
use std::{
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_secs(5);
const MAX_AGE: Duration = Duration::from_secs(15);

struct Sample {
    finished: Instant,
    checked_at: u64,
    result: Result<Value>,
}

impl Sample {
    fn new(result: Result<Value>) -> Self {
        Self {
            finished: Instant::now(),
            checked_at: now(),
            result,
        }
    }

    fn fresh(&self, limit: Duration) -> bool {
        self.finished.elapsed() < limit
            && now()
                .checked_sub(self.checked_at)
                .is_some_and(|age| age < limit.as_secs())
    }
}

#[derive(Default)]
pub(crate) struct Inspector {
    sample: Option<Sample>,
    worker: Option<JoinHandle<Sample>>,
    discard: bool,
}

#[cfg(windows)]
impl Drop for Inspector {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Inspector {
    pub fn invalidate(&mut self) {
        self.sample = None;
        self.discard = self.worker.is_some();
    }

    pub fn refresh(&mut self, paths: &Paths) {
        self.poll(|| {
            let paths = paths.clone();
            move || {
                let mut result = os::network(&paths, "inspect")?;
                if result
                    .get("route")
                    .and_then(|r| r.get("local_default"))
                    .and_then(Value::as_bool)
                    == Some(false)
                {
                    let reaches = crate::runtime::system_test();
                    if let Some(route) = result.get_mut("route").and_then(Value::as_object_mut) {
                        route.insert("system_reaches_app".into(), json!(reaches));
                    }
                }
                Ok(result)
            }
        });
    }

    pub(crate) fn poll<Work: FnOnce() -> Result<Value> + Send + 'static>(
        &mut self,
        create: impl FnOnce() -> Work,
    ) {
        if let Some(worker) = self.worker.take_if(|task| task.is_finished()) {
            let sample = worker
                .join()
                .unwrap_or_else(|_| Sample::new(Err("Network inspection interrupted".into())));
            if !self.discard {
                self.sample = Some(sample);
            }
            self.discard = false;
        }
        if self.worker.is_some()
            || self
                .sample
                .as_ref()
                .is_some_and(|sample| sample.fresh(INTERVAL))
        {
            return;
        }
        let work = create();
        match Builder::new()
            .name("dns-inspection".into())
            .spawn(move || Sample::new(work()))
        {
            Ok(worker) => self.worker = Some(worker),
            Err(error) => self.sample = Some(Sample::new(Err(error.to_string()))),
        }
    }

    fn current(&self) -> Option<&Sample> {
        self.sample.as_ref().filter(|sample| sample.fresh(MAX_AGE))
    }

    pub fn lan(&self) -> Option<Vec<Lan>> {
        let network = self.current()?.result.as_ref().ok()?;
        network["lan"].as_array()?;
        Some(os::lan_from(network))
    }

    pub fn view(&self) -> Value {
        let Some(sample) = self.current() else {
            return json!({"pending": true});
        };
        match &sample.result {
            Ok(network) if network.is_object() => {
                let mut value = network.clone();
                value["checked_at"] = json!(sample.checked_at);
                value
            }
            Ok(_) => json!({"error":"Invalid network inspection"}),
            Err(error) => json!({"error":error,"checked_at":sample.checked_at}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(inspector: &Inspector) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !inspector.worker.as_ref().unwrap().is_finished() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }

    #[cfg(windows)]
    #[test]
    fn shutdown_waits_for_inspection_to_release_the_state_directory() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        let mut inspector = Inspector::default();
        let (release, blocker) = channel();
        let (stopped, notification) = channel();
        inspector.poll(|| {
            move || {
                blocker.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(Value::Null)
            }
        });
        inspector.invalidate();
        let shutdown = std::thread::spawn(move || {
            drop(inspector);
            stopped.send(()).unwrap();
        });
        let early = notification.recv_timeout(Duration::from_millis(100));
        release.send(()).unwrap();
        shutdown.join().unwrap();
        assert_eq!(early, Err(RecvTimeoutError::Timeout));
        notification.try_recv().unwrap();
    }

    #[test]
    fn old_network_cannot_replace_the_new_route_or_lan() {
        let mut inspector = Inspector::default();
        let (release, blocker) = std::sync::mpsc::channel();
        inspector.poll(|| {
            move || {
                blocker.recv().unwrap();
                Ok(json!({"lan":[], "route":{"local_default":true}}))
            }
        });
        inspector.invalidate();
        inspector.invalidate();
        inspector.poll(|| || panic!("a duplicate inspection started"));
        assert_eq!(inspector.view(), json!({"pending":true}));
        assert_eq!(inspector.lan(), None);
        release.send(()).unwrap();
        wait(&inspector);
        inspector.poll(|| || Ok(json!({"lan":[{"address":"192.168.3.2","prefix":24,"interface":"en0"}],"route":{"local_default":false}})));
        assert_eq!(inspector.view(), json!({"pending":true}));
        wait(&inspector);
        inspector.poll(|| || panic!("a fresh inspection was repeated"));
        assert_eq!(inspector.view()["route"]["local_default"], false);
        assert_eq!(inspector.lan().unwrap()[0].network, "192.168.3.0/24");
        assert!(inspector.worker.is_none());
        inspector.invalidate();
        assert!(inspector.lan().is_none());
        assert!(inspector.view()["route"].is_null());
    }

    #[test]
    fn errors_expire_and_unknown_lan_is_not_an_empty_network() {
        let mut inspector = Inspector::default();
        inspector.poll(|| || Err("offline".into()));
        wait(&inspector);
        inspector.poll(|| || panic!("no delay between failures"));
        assert_eq!(inspector.view()["error"], "offline");
        assert!(inspector.lan().is_none());
        assert!(inspector.worker.is_none());
        inspector.sample.as_mut().unwrap().finished -= INTERVAL;
        inspector.poll(|| || Ok(json!({"lan":[],"route":{"local_default":false}})));
        wait(&inspector);
        inspector.poll(|| || panic!("a fresh inspection was repeated"));
        assert_eq!(inspector.lan(), Some(Vec::new()));
        inspector.sample.as_mut().unwrap().checked_at = now() + 60;
        assert!(inspector.lan().is_none());
        inspector.sample.as_mut().unwrap().checked_at = now() - MAX_AGE.as_secs();
        assert!(inspector.view()["route"].is_null());
        inspector.sample.as_mut().unwrap().checked_at = now();
        inspector.sample.as_mut().unwrap().finished -= MAX_AGE;
        assert!(inspector.lan().is_none());
    }
}
