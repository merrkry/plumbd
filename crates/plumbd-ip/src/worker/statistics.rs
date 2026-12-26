use crate::InterfaceId;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

/// One receive queue. Forwarding counts transit frames accepted for egress.
/// Handoffs move work between workers and can precede processing or forwarding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpWorkerMetrics {
    pub interface: InterfaceId,
    pub queue: usize,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub forwarded_packets: u64,
    pub forwarding_drops: u64,
    pub processed_packets: u64,
    pub capacity_drops: u64,
    pub handed_off_packets: u64,
    pub handoff_drops: u64,
}

type InterfaceSlots = (InterfaceId, Arc<[Slot]>);

/// A read-only view that retains no packet queues, routes or devices.
#[derive(Clone, Debug)]
pub struct IpStatistics(pub(crate) Arc<[InterfaceSlots]>);

impl IpStatistics {
    /// Samples each counter independently in interface and queue order.
    pub fn snapshot(&self) -> Vec<IpWorkerMetrics> {
        self.0
            .iter()
            .flat_map(|(interface, slots)| {
                slots
                    .iter()
                    .enumerate()
                    .map(|(queue, slot)| IpWorkerMetrics {
                        interface: *interface,
                        queue,
                        received_packets: slot.received_packets.load(Relaxed),
                        received_bytes: slot.received_bytes.load(Relaxed),
                        forwarded_packets: slot.forwarded_packets.load(Relaxed),
                        forwarding_drops: slot.forwarding_drops.load(Relaxed),
                        processed_packets: slot.processed_packets.load(Relaxed),
                        capacity_drops: slot.capacity_drops.load(Relaxed),
                        handed_off_packets: slot.handed_off_packets.load(Relaxed),
                        handoff_drops: slot.handoff_drops.load(Relaxed),
                    })
            })
            .collect()
    }
}

// One writer per cache line. Publish a batch without contending with other
// queues or having readers take a lock in the receive loop.
#[derive(Debug, Default)]
#[repr(align(64))]
pub(crate) struct Slot {
    received_packets: AtomicU64,
    received_bytes: AtomicU64,
    forwarded_packets: AtomicU64,
    forwarding_drops: AtomicU64,
    processed_packets: AtomicU64,
    capacity_drops: AtomicU64,
    handed_off_packets: AtomicU64,
    handoff_drops: AtomicU64,
}

pub(super) struct Statistics {
    queue: usize,
    slots: Arc<[Slot]>,
    pub(super) received_packets: u64,
    pub(super) received_bytes: u64,
    pub(super) forwarded_packets: u64,
    pub(super) forwarding_drops: u64,
    pub(super) processed_packets: u64,
    pub(super) capacity_drops: u64,
    pub(super) handed_off_packets: u64,
    pub(super) handoff_drops: u64,
}

impl Statistics {
    pub(super) fn new(queue: usize, slots: Arc<[Slot]>) -> Self {
        Self {
            queue,
            slots,
            received_packets: 0,
            received_bytes: 0,
            forwarded_packets: 0,
            forwarding_drops: 0,
            processed_packets: 0,
            capacity_drops: 0,
            handed_off_packets: 0,
            handoff_drops: 0,
        }
    }

    pub(super) fn publish(&self) {
        let slot = &self.slots[self.queue];
        slot.received_packets.store(self.received_packets, Relaxed);
        slot.received_bytes.store(self.received_bytes, Relaxed);
        slot.forwarded_packets
            .store(self.forwarded_packets, Relaxed);
        slot.forwarding_drops.store(self.forwarding_drops, Relaxed);
        slot.processed_packets
            .store(self.processed_packets, Relaxed);
        slot.capacity_drops.store(self.capacity_drops, Relaxed);
        slot.handed_off_packets
            .store(self.handed_off_packets, Relaxed);
        slot.handoff_drops.store(self.handoff_drops, Relaxed);
    }
}

impl Drop for Statistics {
    fn drop(&mut self) {
        self.publish();
        tracing::debug!(
            queue = self.queue,
            received_packets = self.received_packets,
            received_bytes = self.received_bytes,
            forwarded_packets = self.forwarded_packets,
            forwarding_drops = self.forwarding_drops,
            processed_packets = self.processed_packets,
            capacity_drops = self.capacity_drops,
            handed_off_packets = self.handed_off_packets,
            handoff_drops = self.handoff_drops,
            "IP receive worker stopped"
        );
    }
}
