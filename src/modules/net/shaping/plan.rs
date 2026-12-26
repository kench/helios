//! What uplink shaping changes (LLD 3, section 11.5): for each uplink a rule matches, Helios's
//! queue at the rule's rate, unless someone else's qdisc is there; on the rest, none of Helios's.

use std::collections::BTreeMap;
use std::io;

use super::kernel::{Kind, Queue, QueueKernel};
use super::{Applied, Rule, rule_for};

/// One change to an uplink's queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// Helios's queue at this rate.
    Set {
        index: u32,
        name: String,
        rate_kbps: u32,
    },
    /// No queue of Helios's.
    Remove { index: u32, name: String },
}

/// The changes that take `links` (index and name, the ones that may be shaped) from `queues` to
/// what `rules` want, and what's true of each matched uplink that no change will alter.
pub(crate) fn changes(
    links: &[(u32, String)],
    rules: &[Rule],
    queues: &BTreeMap<u32, Queue>,
) -> (Vec<Change>, BTreeMap<String, Applied>) {
    let mut changes = Vec::new();
    let mut steady = BTreeMap::new();
    for (index, name) in links {
        let queue = queues.get(index).unwrap_or(&Queue::Default);
        match (rule_for(rules, name), queue) {
            (Some(_), Queue::Foreign(kind)) => {
                steady.insert(
                    name.clone(),
                    Applied {
                        state: "foreign_qdisc".into(),
                        error: Some(format!("{kind} is already the root qdisc")),
                    },
                );
            }
            (Some(rule), Queue::Ours { rate_kbps, .. }) if *rate_kbps == Some(rule.rate_kbps) => {
                steady.insert(name.clone(), applied());
            }
            (Some(rule), _) => changes.push(Change::Set {
                index: *index,
                name: name.clone(),
                rate_kbps: rule.rate_kbps,
            }),
            (None, Queue::Ours { .. }) => changes.push(Change::Remove {
                index: *index,
                name: name.clone(),
            }),
            (None, _) => {}
        }
    }
    (changes, steady)
}

fn applied() -> Applied {
    Applied {
        state: "applied".into(),
        error: None,
    }
}

/// What one reconcile did.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) applied: Vec<(Change, Option<Kind>)>,
    /// Changes the kernel refused, with why.
    pub(crate) failed: Vec<(Change, String)>,
    /// Each matched uplink's state, for the net module's report (`STATUS`).
    pub(crate) status: BTreeMap<String, Applied>,
}

/// Reads the queues, works out the changes and applies them, CAKE first unless `kinds` says
/// otherwise.
///
/// # Errors
///
/// When the queues can't be read. A refused change is recorded in [`Outcome::failed`] and the
/// rest still applied.
pub(crate) fn reconcile(
    queues: &dyn QueueKernel,
    links: &[(u32, String)],
    rules: &[Rule],
    kinds: &[Kind],
) -> io::Result<Outcome> {
    let current = queues.queues()?;
    let (changes, status) = changes(links, rules, &current);
    let mut outcome = Outcome {
        status,
        ..Outcome::default()
    };
    for change in changes {
        let result = match &change {
            Change::Set {
                index, rate_kbps, ..
            } => {
                let queue = current.get(index).unwrap_or(&Queue::Default);
                queues.set(*index, *rate_kbps, queue, kinds).map(Some)
            }
            Change::Remove { index, .. } => queues.remove(*index).map(|()| None),
        };
        match (result, &change) {
            (Ok(kind), Change::Set { name, .. }) => {
                outcome.status.insert(name.clone(), applied());
                outcome.applied.push((change, kind));
            }
            (Ok(kind), Change::Remove { .. }) => outcome.applied.push((change, kind)),
            (Err(error), Change::Set { name, .. }) => {
                outcome.status.insert(
                    name.clone(),
                    Applied {
                        state: "failed".into(),
                        error: Some(error.to_string()),
                    },
                );
                outcome.failed.push((change, error.to_string()));
            }
            (Err(error), Change::Remove { .. }) => {
                outcome.failed.push((change, error.to_string()));
            }
        }
    }
    Ok(outcome)
}

/// Takes Helios's queue off every interface.
///
/// # Errors
///
/// When the queues can't be read; refused removals are in the outcome.
pub(crate) fn remove(queues: &dyn QueueKernel) -> io::Result<Outcome> {
    let mut outcome = Outcome::default();
    for (index, queue) in queues.queues()? {
        if !matches!(queue, Queue::Ours { .. }) {
            continue;
        }
        let change = Change::Remove {
            index,
            name: index.to_string(),
        };
        match queues.remove(index) {
            Ok(()) => outcome.applied.push((change, None)),
            Err(error) => outcome.failed.push((change, error.to_string())),
        }
    }
    Ok(outcome)
}
