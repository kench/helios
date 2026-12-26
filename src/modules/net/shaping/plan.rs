//! What uplink shaping changes (LLD 3, section 11.5): for each uplink a rule matches, Helios's
//! queue at the rule's rate (or an automatic rule's current one, section 11.11), unless someone
//! else's qdisc is there; on the rest, none of Helios's.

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
/// what `rules` want, and what's true of each matched uplink that no change will alter. An
/// uplink in `targets` (automatic rules) takes that rate rather than its rule's.
pub(crate) fn changes(
    links: &[(u32, String)],
    rules: &[Rule],
    queues: &BTreeMap<u32, Queue>,
    targets: &BTreeMap<String, u32>,
) -> (Vec<Change>, BTreeMap<String, Applied>) {
    let mut changes = Vec::new();
    let mut steady = BTreeMap::new();
    for (index, name) in links {
        let queue = queues.get(index).unwrap_or(&Queue::Default);
        let rule = rule_for(rules, name);
        let wanted = rule.map(|rule| {
            targets
                .get(name)
                .copied()
                .unwrap_or_else(|| rule.base_kbps())
        });
        match (wanted, queue) {
            (Some(_), Queue::Foreign(kind)) => {
                steady.insert(
                    name.clone(),
                    Applied::not("foreign_qdisc", format!("{kind} is already the root qdisc")),
                );
            }
            (Some(wanted), Queue::Ours { rate_kbps, .. }) if *rate_kbps == Some(wanted) => {
                steady.insert(name.clone(), Applied::applied(wanted));
            }
            (Some(wanted), _) => changes.push(Change::Set {
                index: *index,
                name: name.clone(),
                rate_kbps: wanted,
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
    targets: &BTreeMap<String, u32>,
) -> io::Result<Outcome> {
    let current = queues.queues()?;
    let (changes, status) = changes(links, rules, &current, targets);
    let mut outcome = Outcome {
        status,
        ..Outcome::default()
    };
    for change in changes {
        let (result, set) = match &change {
            Change::Set {
                index,
                name,
                rate_kbps,
            } => {
                let queue = current.get(index).unwrap_or(&Queue::Default);
                (
                    queues.set(*index, *rate_kbps, queue, kinds).map(Some),
                    Some((name.clone(), *rate_kbps)),
                )
            }
            Change::Remove { index, .. } => (queues.remove(*index).map(|()| None), None),
        };
        match result {
            Ok(kind) => {
                if let Some((name, rate)) = set {
                    outcome.status.insert(name, Applied::applied(rate));
                }
                outcome.applied.push((change, kind));
            }
            Err(error) => {
                if let Some((name, _)) = set {
                    outcome
                        .status
                        .insert(name, Applied::not("failed", error.to_string()));
                }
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
