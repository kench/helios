//! The offline queue (LLD 2, section 6): events wait here while Helios is disconnected, and the
//! oldest is dropped when it's full. Nothing is written to disk.
//!
//! One class of entries can have its own, smaller cap inside the queue: `stream.metrics` windows
//! (LLD 15, section 4.4), so a long outage doesn't fill the queue with them and push out other
//! events. When the class is at its cap, its own oldest entry is dropped first.

use std::collections::VecDeque;

/// A bounded first-in, first-out queue that drops its oldest entry when full, and counts what it
/// dropped.
#[derive(Debug)]
pub(crate) struct OfflineQueue<T> {
    entries: VecDeque<T>,
    capacity: usize,
    dropped: u64,
    class: Option<Class<T>>,
}

/// The event type with its own cap: `stream.metrics`, at most [`METRICS_WINDOWS`] of them.
pub(crate) const METRICS_EVENT: &str = "stream.metrics";
/// The most `stream.metrics` windows kept while offline: 10 minutes at the default 10 s.
pub(crate) const METRICS_WINDOWS: usize = 60;

/// Entries with their own cap.
#[derive(Debug)]
struct Class<T> {
    member: fn(&T) -> bool,
    cap: usize,
    /// How many are queued.
    len: usize,
}

impl<T> OfflineQueue<T> {
    /// An empty queue for at most `capacity` messages (at least one).
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            dropped: 0,
            class: None,
        }
    }

    /// Gives the entries `member` picks their own cap of `cap` (at least one) inside the queue.
    pub(crate) fn with_class_cap(mut self, member: fn(&T) -> bool, cap: usize) -> Self {
        self.class = Some(Class {
            member,
            cap: cap.max(1),
            len: 0,
        });
        self
    }

    /// Whether `message` is in the capped class.
    fn member(&self, message: &T) -> bool {
        self.class
            .as_ref()
            .is_some_and(|class| (class.member)(message))
    }

    /// Counts an entry of the class in (`1`) or out (`-1`).
    fn count(&mut self, message: &T, added: bool) {
        if self.member(message)
            && let Some(class) = self.class.as_mut()
        {
            if added {
                class.len += 1;
            } else {
                class.len = class.len.saturating_sub(1);
            }
        }
    }

    /// Makes room for one more of the class: drops its oldest (`oldest`) or newest entry if
    /// it's at its cap.
    fn make_class_room(&mut self, message: &T, oldest: bool) {
        let Some(class) = self.class.as_ref().filter(|_| self.member(message)) else {
            return;
        };
        if class.len < class.cap {
            return;
        }
        let member = class.member;
        let position = if oldest {
            self.entries.iter().position(member)
        } else {
            self.entries.iter().rposition(member)
        };
        if let Some(dropped) = position.and_then(|at| self.entries.remove(at)) {
            self.count(&dropped, false);
            self.dropped += 1;
        }
    }

    /// Adds `message`, dropping the oldest entry if the queue is full (the oldest of its class,
    /// if the class is full).
    pub(crate) fn push(&mut self, message: T) {
        self.make_class_room(&message, true);
        if self.entries.len() == self.capacity
            && let Some(dropped) = self.entries.pop_front()
        {
            self.count(&dropped, false);
            self.dropped += 1;
        }
        self.count(&message, true);
        self.entries.push_back(message);
    }

    /// Puts `message` back at the front, for one that couldn't be sent after all. If the queue
    /// (or its class) filled up meanwhile, the newest entry is the one dropped.
    pub(crate) fn push_front(&mut self, message: T) {
        self.make_class_room(&message, false);
        if self.entries.len() == self.capacity
            && let Some(dropped) = self.entries.pop_back()
        {
            self.count(&dropped, false);
            self.dropped += 1;
        }
        self.count(&message, true);
        self.entries.push_front(message);
    }

    /// The oldest message, if any.
    pub(crate) fn pop(&mut self) -> Option<T> {
        let message = self.entries.pop_front()?;
        self.count(&message, false);
        Some(message)
    }

    /// Takes every waiting message, oldest first.
    #[cfg(feature = "module-stream")]
    pub(crate) fn drain(&mut self) -> Vec<T> {
        if let Some(class) = self.class.as_mut() {
            class.len = 0;
        }
        self.entries.drain(..).collect()
    }

    /// How many messages are waiting.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is waiting.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many messages were dropped since the queue was made.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(n: u8) -> String {
        format!("t/{n}")
    }

    #[test]
    fn keeps_order_and_drops_the_oldest_when_full() {
        let mut queue = OfflineQueue::new(2);
        assert!(queue.is_empty());

        queue.push(message(1));
        queue.push(message(2));
        queue.push(message(3));

        assert_eq!(queue.len(), 2);
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.pop(), Some(message(2)));
        assert_eq!(queue.pop(), Some(message(3)));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn puts_unsent_messages_back_at_the_front() {
        let mut queue = OfflineQueue::new(2);
        queue.push(message(2));
        queue.push(message(3));

        queue.push_front(message(1));

        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.pop(), Some(message(1)));
        assert_eq!(queue.pop(), Some(message(2)));
    }

    #[allow(clippy::ptr_arg)] // the queue's entries are Strings
    fn metrics(message: &String) -> bool {
        message.starts_with('m')
    }

    #[test]
    fn a_capped_class_drops_its_own_oldest_first() {
        let mut queue = OfflineQueue::new(5).with_class_cap(metrics, 2);
        for message in ["e1", "m1", "m2", "e2", "m3"] {
            queue.push(message.to_owned());
        }
        // m1 went to make room for m3; the other events stay.
        assert_eq!(queue.len(), 4);
        assert_eq!(queue.dropped(), 1);
        queue.push("e3".to_owned());
        queue.push("e4".to_owned());
        // Full: the oldest entry goes, whatever it is.
        assert_eq!(queue.dropped(), 2);
        let order: Vec<String> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(order, ["m2", "e2", "m3", "e3", "e4"]);

        // Popping counts the class down, and a put-back drops the class's newest if it's full.
        queue.push("m4".to_owned());
        queue.push("m5".to_owned());
        let first = queue.pop().expect("m4");
        queue.push("m6".to_owned());
        queue.push_front(first);
        assert_eq!(queue.dropped(), 3);
        let order: Vec<String> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(order, ["m4", "m5"]);
    }

    #[cfg(feature = "module-stream")]
    #[test]
    fn drains_everything_and_starts_the_class_again() {
        let mut queue = OfflineQueue::new(5).with_class_cap(metrics, 1);
        queue.push("m1".to_owned());
        queue.push("e1".to_owned());
        assert_eq!(queue.drain(), ["m1", "e1"]);
        assert!(queue.is_empty());
        queue.push("m2".to_owned());
        assert_eq!(queue.dropped(), 0);
    }

    #[test]
    fn a_full_queue_keeps_the_class_count() {
        let mut queue = OfflineQueue::new(2).with_class_cap(metrics, 2);
        queue.push("m1".to_owned());
        queue.push("m2".to_owned());
        queue.push("e1".to_owned()); // drops m1 (the queue is full)
        queue.push_front("e0".to_owned()); // drops e1, the newest
        queue.push("m3".to_owned()); // the class has one: the queue's oldest goes
        let order: Vec<String> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(order, ["m2", "m3"]);
        assert_eq!(queue.dropped(), 3);
    }

    #[test]
    fn holds_at_least_one() {
        let mut queue = OfflineQueue::new(0);
        queue.push(message(1));

        assert_eq!(queue.len(), 1);
    }
}
