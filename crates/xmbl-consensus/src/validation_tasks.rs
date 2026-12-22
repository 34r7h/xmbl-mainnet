//! `packages/consensus/src/validation-tasks.js`: who must validate which raw tx, indexed by leader and by tx, and
//! persisted per (leader, tx) in the mempool's store. A task is the JSON object JS keeps:
//! `{task: "<rawTxId>:<leader>:validate", complete, leaderId}`.
use indexmap::IndexMap;
use serde_json::{json, Value};
use xmbl_cubic_ledger::ledger::Kv;

use crate::mempool::Mempool;

/// The raw tx id a task id names: everything before the first `:`.
pub fn raw_tx_id_of(task_id: &str) -> &str {
    task_id.split(':').next().unwrap_or(task_id)
}

fn task_id(t: &Value) -> Option<&str> {
    t.get("task").and_then(Value::as_str)
}

/// The tasks, by leader (in assignment order) and by tx.
#[derive(Debug, Default, Clone)]
pub struct TaskManager {
    /// leader → taskId → task.
    pub tasks: IndexMap<String, IndexMap<String, Value>>,
    /// rawTxId → leader → task ids.
    pub by_tx: IndexMap<String, IndexMap<String, Vec<String>>>,
}

impl TaskManager {
    fn index(&mut self, leader: &str, task: Value) -> bool {
        let Some(id) = task_id(&task).map(str::to_string) else {
            return false;
        };
        let mine = self.tasks.entry(leader.to_string()).or_default();
        if mine.contains_key(&id) {
            return false;
        }
        mine.insert(id.clone(), task);
        self.by_tx
            .entry(raw_tx_id_of(&id).to_string())
            .or_default()
            .entry(leader.to_string())
            .or_default()
            .push(id);
        true
    }

    /// `hydrate(keep)`: index the task rows the mempool read at boot, dropping (and deleting) those whose tx
    /// `keep` refuses. Returns how many were indexed.
    pub fn hydrate<K: Kv>(&mut self, store: &mut Mempool<K>, keep: impl Fn(&str) -> bool) -> usize {
        let all = std::mem::take(&mut store.validation_tasks);
        let mut n = 0;
        let mut dropped: IndexMap<(String, String), ()> = IndexMap::new();
        for (leader, tasks) in all {
            for t in tasks {
                let Some(id) = task_id(&t).map(str::to_string) else {
                    continue;
                };
                let raw = raw_tx_id_of(&id).to_string();
                if !keep(&raw) {
                    dropped.insert((leader.clone(), raw), ());
                    continue;
                }
                if self.index(&leader, t) {
                    n += 1;
                }
            }
        }
        for (leader, raw) in dropped.into_keys() {
            store.clear_validation_tasks_for(&leader, &raw);
        }
        n
    }

    fn persist<K: Kv>(&self, store: &mut Mempool<K>, leader: &str, raw: &str) {
        let list = self.tasks_of(leader, raw);
        store.set_validation_tasks_for(leader, raw, &list);
    }

    /// `createTasks(rawTxId, leaders)`.
    pub fn create_tasks(raw: &str, leaders: &[String]) -> Vec<Value> {
        leaders
            .iter()
            .map(|l| json!({ "task": format!("{raw}:{l}:validate"), "complete": false, "leaderId": l }))
            .collect()
    }

    /// `assignTasks(rawTxId, tasks)`: index each (a task already held keeps the held one), persist each leader.
    pub fn assign_tasks<K: Kv>(&mut self, store: &mut Mempool<K>, raw: &str, tasks: &[Value]) {
        let mut touched: Vec<String> = Vec::new();
        for t in tasks {
            let leader = t
                .get("leaderId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            self.index(&leader, t.clone());
            if !touched.contains(&leader) {
                touched.push(leader);
            }
        }
        for l in touched {
            self.persist(store, &l, raw);
        }
    }

    /// `completeTask(leader, taskId)`.
    pub fn complete_task<K: Kv>(&mut self, store: &mut Mempool<K>, leader: &str, id: &str) {
        let Some(t) = self.tasks.get_mut(leader).and_then(|m| m.get_mut(id)) else {
            return;
        };
        if t.get("complete") == Some(&Value::Bool(true)) {
            return;
        }
        if let Value::Object(o) = t {
            o.insert("complete".into(), Value::Bool(true));
        }
        self.persist(store, leader, raw_tx_id_of(id));
    }

    /// Whether a task is complete (JS truthiness).
    pub fn is_complete(t: &Value) -> bool {
        crate::js::truthy(t.get("complete"))
    }

    /// `getTasksForLeader(leader)`.
    pub fn tasks_for_leader(&self, leader: &str) -> Vec<Value> {
        self.tasks
            .get(leader)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// `getTask(leader, taskId)`.
    pub fn get_task(&self, leader: &str, id: &str) -> Option<&Value> {
        self.tasks.get(leader)?.get(id)
    }

    /// `tasksOf(leader, rawTxId)`.
    pub fn tasks_of(&self, leader: &str, raw: &str) -> Vec<Value> {
        let Some(ids) = self.by_tx.get(raw).and_then(|m| m.get(leader)) else {
            return Vec::new();
        };
        let mine = self.tasks.get(leader);
        ids.iter()
            .filter_map(|i| mine.and_then(|m| m.get(i)).cloned())
            .collect()
    }

    /// `leadersHolding(rawTxId)`.
    pub fn leaders_holding(&self, raw: &str) -> Vec<String> {
        self.by_tx
            .get(raw)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// `getKnownLeaderIds()`.
    pub fn known_leaders(&self) -> Vec<String> {
        self.tasks.keys().cloned().collect()
    }

    /// `size()`: (tasks, txs).
    pub fn size(&self) -> (usize, usize) {
        (
            self.tasks.values().map(IndexMap::len).sum(),
            self.by_tx.len(),
        )
    }

    /// `clearTasksForRawTx(rawTxId)`.
    pub fn clear_tasks_for_raw_tx<K: Kv>(&mut self, store: &mut Mempool<K>, raw: &str) {
        let Some(by_leader) = self.by_tx.shift_remove(raw) else {
            return;
        };
        for (leader, ids) in by_leader {
            if let Some(mine) = self.tasks.get_mut(&leader) {
                for i in &ids {
                    mine.shift_remove(i);
                }
            }
            store.clear_validation_tasks_for(&leader, raw);
            if self.tasks.get(&leader).is_some_and(IndexMap::is_empty) {
                self.tasks.shift_remove(&leader);
                store.clear_validation_tasks(&leader);
            }
        }
    }
}
