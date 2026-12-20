//! Leader election from pulse evidence — port of `packages/consensus/src/leader-election.js`.
//!
//! The JS reads `Date.now()`; every method here takes `now` (milliseconds) explicitly, so the same sequence of
//! calls at the same times gives the same answers. Uptime is keyed by IP: node ids behind one address share a
//! record. Score is `count / (avg_response_time + 1)`, highest first, ties in first-pulse order.
//!
//! Recorded, not endorsed (see `leader-election.test.mjs` §6): a node that never reports a response time keeps
//! an average of 0 and outranks an equally active node that reported fast responses.
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub struct Uptime {
    /// Time of the last counted pulse (ms).
    pub timestamp: i64,
    pub count: u64,
    pub avg_response_time: f64,
}

#[derive(Debug, Clone)]
pub struct LeaderElection {
    uptime: Vec<(String, Uptime)>,
    node_to_ip: HashMap<String, String>,
    pub pulse_interval: i64,
    /// A pulse more than this long after the previous one resets the record.
    pub timeout: i64,
    pub leader_rotation_interval: i64,
    pub last_election_time: i64,
    current_leaders: Vec<String>,
}

impl LeaderElection {
    pub fn new(now: i64) -> Self {
        LeaderElection {
            uptime: Vec::new(),
            node_to_ip: HashMap::new(),
            pulse_interval: 20_000,
            timeout: 60_000,
            leader_rotation_interval: 4 * 60 * 60 * 1000,
            last_election_time: now,
            current_leaders: Vec::new(),
        }
    }

    /// A pulse from `node_id` at `ip`. `None` response time still counts as presence and leaves the average alone;
    /// on a new or reset record, `None` (and 0) start the average at 0.
    pub fn record_pulse(&mut self, now: i64, node_id: &str, ip: &str, response_time: Option<f64>) {
        self.node_to_ip.insert(node_id.to_string(), ip.to_string());
        let first = match response_time {
            Some(r) if !r.is_nan() => r,
            _ => 0.0,
        };
        let timeout = self.timeout;
        match self.uptime.iter_mut().find(|(k, _)| k == ip) {
            None => self.uptime.push((
                ip.to_string(),
                Uptime {
                    timestamp: now,
                    count: 1,
                    avg_response_time: first,
                },
            )),
            Some((_, e)) => {
                if now - e.timestamp > timeout {
                    *e = Uptime {
                        timestamp: now,
                        count: 1,
                        avg_response_time: first,
                    };
                } else {
                    e.count += 1;
                    if let Some(r) = response_time {
                        e.avg_response_time =
                            (e.avg_response_time * (e.count - 1) as f64 + r) / e.count as f64;
                    }
                    e.timestamp = now;
                }
            }
        }
    }

    pub fn get_uptime(&self, node_id: &str) -> Option<&Uptime> {
        let ip = self.node_to_ip.get(node_id)?;
        self.uptime.iter().find(|(k, _)| k == ip).map(|(_, u)| u)
    }

    /// Re-elects only when the rotation interval has passed or there are no leaders.
    pub fn elect_leaders(&mut self, now: i64, count: usize) -> Vec<String> {
        if now - self.last_election_time >= self.leader_rotation_interval
            || self.current_leaders.is_empty()
        {
            self.current_leaders = self.perform_election(count);
            self.last_election_time = now;
        }
        self.current_leaders.clone()
    }

    pub fn force_election(&mut self, now: i64, count: usize) -> Vec<String> {
        self.current_leaders = self.perform_election(count);
        self.last_election_time = now;
        self.current_leaders.clone()
    }

    pub fn get_current_leaders(&self) -> Vec<String> {
        self.current_leaders.clone()
    }

    pub fn get_time_until_next_election(&self, now: i64) -> i64 {
        (self.leader_rotation_interval - (now - self.last_election_time)).max(0)
    }

    fn perform_election(&self, count: usize) -> Vec<String> {
        let mut scored: Vec<(&str, f64)> = self
            .uptime
            .iter()
            .map(|(ip, u)| (ip.as_str(), u.count as f64 / (u.avg_response_time + 1.0)))
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .take(count)
            .map(|(ip, _)| ip.to_string())
            .collect()
    }
}
