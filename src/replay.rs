use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::SALT_LEN;

const MAX_SALTS: usize = 4096;
const MAX_AGE: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, Default)]
pub(crate) struct ReplayFilter {
    inner: Arc<Mutex<ReplayState>>,
}

#[derive(Debug, Default)]
struct ReplayState {
    salts: HashSet<[u8; SALT_LEN]>,
    order: VecDeque<([u8; SALT_LEN], Instant)>,
}

impl ReplayFilter {
    pub(crate) fn check_and_add(&self, salt: [u8; SALT_LEN]) -> bool {
        let now = Instant::now();
        let mut state = self.inner.lock().expect("replay filter lock");
        while let Some((old_salt, created)) = state.order.front().copied() {
            if now.duration_since(created) <= MAX_AGE && state.order.len() < MAX_SALTS {
                break;
            }
            state.order.pop_front();
            state.salts.remove(&old_salt);
        }
        if !state.salts.insert(salt) {
            return true;
        }
        state.order.push_back((salt, now));
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_salt() {
        let filter = ReplayFilter::default();
        let salt = [7; SALT_LEN];
        assert!(!filter.check_and_add(salt));
        assert!(filter.check_and_add(salt));
        assert!(!filter.check_and_add([8; SALT_LEN]));
    }
}
