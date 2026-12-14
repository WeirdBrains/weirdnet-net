//! The DHT store's limits and the announcer's pacing.
use crate::provide::{Announcer, ProvideLimits, Store};
use libp2p::PeerId;
use libp2p::kad::store::RecordStore;
use libp2p::kad::{ProviderRecord, Record, RecordKey};
use std::time::{Duration, Instant};

fn key(i: usize) -> RecordKey {
    RecordKey::new(&format!("/weirdnet/content/1/{i}"))
}

#[test]
fn a_node_provides_past_libp2ps_default_of_1024_keys() {
    let me = PeerId::random();
    let mut s = Store::new(me, ProvideLimits::default());
    for i in 0..5000 {
        s.add_provider(ProviderRecord::new(key(i), me, vec![])).unwrap();
    }
    assert_eq!(s.own_keys(), 5000);
    assert_eq!(s.provided().count(), 5000);
    s.remove_provider(&key(7), &me);
    assert_eq!(s.own_keys(), 4999);
    assert!(s.providers(&key(7)).is_empty());
}

#[test]
fn own_keys_and_others_keys_have_separate_limits() {
    let me = PeerId::random();
    let limits = ProvideLimits { max_local_keys: 3, max_remote_keys: 2, max_records: 1, ..Default::default() };
    let mut s = Store::new(me, limits);
    for i in 0..3 {
        s.add_provider(ProviderRecord::new(key(i), me, vec![])).unwrap();
    }
    assert!(s.add_provider(ProviderRecord::new(key(3), me, vec![])).is_err());
    // re-adding a key already provided is not a new key
    s.add_provider(ProviderRecord::new(key(0), me, vec![])).unwrap();
    let other = PeerId::random();
    s.add_provider(ProviderRecord::new(key(10), other, vec![])).unwrap();
    s.add_provider(ProviderRecord::new(key(11), other, vec![])).unwrap();
    assert!(s.add_provider(ProviderRecord::new(key(12), other, vec![])).is_err());
    // another provider for a key already held is fine, and our own keys still have room
    s.add_provider(ProviderRecord::new(key(10), PeerId::random(), vec![])).unwrap();
    s.add_provider(ProviderRecord::new(key(1), other, vec![])).unwrap();
    assert_eq!(s.remote_keys(), 2);
    s.remove_provider(&key(11), &other);
    s.add_provider(ProviderRecord::new(key(12), other, vec![])).unwrap();
    // limits change while the store is in use
    s.limits.max_local_keys = 4;
    s.add_provider(ProviderRecord::new(key(3), me, vec![])).unwrap();
    s.put(Record::new(key(20), b"a".to_vec())).unwrap();
    assert!(s.put(Record::new(key(21), b"b".to_vec())).is_err());
    s.put(Record::new(key(20), b"c".to_vec())).unwrap();
    s.remove(&key(20));
    s.put(Record::new(key(21), b"b".to_vec())).unwrap();
}

#[test]
fn announcements_go_out_a_budget_at_a_time_new_keys_first() {
    let mut a = Announcer::default();
    let t0 = Instant::now();
    let day = Duration::from_secs(86_400);
    for i in 0..25u32 {
        assert!(a.add(i.to_be_bytes().to_vec()));
    }
    assert!(!a.add(0u32.to_be_bytes().to_vec()));
    assert_eq!(a.next(t0, 10, day).len(), 10);
    assert_eq!(a.status().waiting, 15);
    a.remove(&10u32.to_be_bytes());
    assert_eq!(a.next(t0, 10, day).len(), 10);
    assert_eq!(a.next(t0, 10, day).len(), 4, "the dropped key is skipped");
    assert!(a.next(t0, 10, day).is_empty(), "nothing is due before the republish time");
    // a day later every remaining key is due again, still a budget at a time
    let later = t0 + day;
    assert_eq!(a.next(later, 16, day).len(), 16);
    assert_eq!(a.next(later, 16, day).len(), 8);
    // a new key goes ahead of due republishes
    a.add(b"new".to_vec());
    let t2 = later + day;
    assert_eq!(a.next(t2, 1, day), vec![b"new".to_vec()]);
    assert_eq!(a.status().keys, 25);
    assert_eq!(a.status().announced, 10 + 10 + 4 + 16 + 8 + 1);
}
