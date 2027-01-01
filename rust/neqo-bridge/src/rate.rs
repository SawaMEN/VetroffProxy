//! Sender-side controllers for Neqo. Neqo retains packet loss detection, PTO,
//! MTU discovery and anti-amplification. Every path gets its own sampler.
//! BBRv1 model: draft-cardwell-iccrg-bbr-congestion-control-02, sections 4-5.
//! Gains, loss cap and startup limits are local policy, not wire parameters.
use neqo_transport::RateControl;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const MAX_WINDOW: usize = 32 << 20;
const FIXED: u64 = 20_000;
const COMPENSATE: u64 = 10_000;
const VEGAS: u64 = 4;
const HIGH: f64 = 2.885;

pub(crate) fn policy(id: &str) -> Option<u64> {
    match id {
        "bbr" => Some(1),
        "bbr-conservative" => Some(2),
        "bbr-aggressive" => Some(3),
        "vegas" => Some(VEGAS),
        _ => {
            let (kind, raw) = id.split_once(':')?;
            let n = raw.parse::<u64>().ok()?;
            if !(1..=10_000).contains(&n) || raw != n.to_string() {
                return None;
            }
            match kind {
                "brutal" => Some(COMPENSATE + n),
                "brutal-fixed" => Some(FIXED + n),
                _ => None,
            }
        }
    }
}

pub(crate) fn create(id: u64, mtu: usize, now: Instant) -> Box<dyn RateControl> {
    Box::new(Sender::new(id, mtu, now))
}

#[derive(Debug, Copy, Clone)]
struct Stamp {
    bytes: usize,
    sent: Instant,
    first: Instant,
    delivered: u64,
    delivered_at: Instant,
    limited: bool,
}
#[derive(Debug, Copy, Clone, PartialEq)]
enum Phase {
    Startup,
    Drain,
    ProbeBw(usize),
    ProbeRtt,
}

#[derive(Debug)]
struct Sender {
    id: u64,
    mtu: usize,
    cwnd: usize,
    rate: f64, // bytes/second
    next: Instant,
    pending: HashMap<u64, Stamp>,
    delivered: u64,
    delivered_at: Instant,
    first_sent: Instant,
    sample: Option<Stamp>,
    batch: usize,
    round_end: u64,
    min_rtt: f64,
    min_at: Instant,
    srtt: f64,
    // BBR
    phase: Phase,
    cycle: Instant,
    probe_exit: Option<Instant>,
    probe_round: u64,
    max_bw: [f64; 10],
    slot: usize,
    full_bw: f64,
    plateau: u8,
    prior_window: usize,
    recovery_until: Option<Instant>,
    // Vegas
    vegas_slow: bool,
    // Brutal. Five one-second bins, expired even on an idle path.
    origin: Instant,
    bins: [(u64, u64, u64); 5],
}

impl Sender {
    fn new(id: u64, mtu: usize, now: Instant) -> Self {
        let cwnd = 10 * mtu;
        let rate = if id > COMPENSATE {
            Self::target(id)
        } else {
            HIGH * cwnd as f64 / 0.1
        };
        Self {
            id,
            mtu,
            cwnd,
            rate,
            next: now,
            pending: HashMap::new(),
            delivered: 0,
            delivered_at: now,
            first_sent: now,
            sample: None,
            batch: 0,
            round_end: 0,
            min_rtt: f64::INFINITY,
            min_at: now,
            srtt: 0.1,
            phase: Phase::Startup,
            cycle: now,
            probe_exit: None,
            probe_round: 0,
            max_bw: [0.; 10],
            slot: 0,
            full_bw: 0.,
            plateau: 0,
            prior_window: cwnd,
            recovery_until: None,
            vegas_slow: true,
            origin: now,
            bins: [(0, 0, 0); 5],
        }
    }

    fn target(id: u64) -> f64 {
        let base = if id > FIXED { FIXED } else { COMPENSATE };
        (id - base) as f64 * 125_000.
    }

    fn brutal(&mut self, now: Instant, acked: u64, lost: u64) {
        let sec = now.saturating_duration_since(self.origin).as_secs();
        let bin = &mut self.bins[(sec % 5) as usize];
        if bin.0 != sec {
            *bin = (sec, 0, 0);
        }
        bin.1 += acked;
        bin.2 += lost;
        let (a, l) = self
            .bins
            .iter()
            .filter(|b| sec.saturating_sub(b.0) < 5)
            .fold((0, 0), |(a, l), b| (a + b.1, l + b.2));
        let gain = if self.id <= FIXED && a + l >= (50 * self.mtu) as u64 && a != 0 {
            ((a + l) as f64 / a as f64).min(1.25)
        } else {
            1.
        };
        self.rate = Self::target(self.id) * gain;
        self.cwnd = (2. * self.srtt * self.rate) as usize;
    }

    fn vegas(&mut self, round: bool, bytes: usize) {
        let queued = self.cwnd as f64 / self.mtu as f64 * (1. - self.min_rtt / self.srtt).max(0.);
        if queued > 2. {
            self.vegas_slow = false;
        }
        if self.vegas_slow {
            self.cwnd += bytes;
        } else if round {
            if queued < 2. {
                self.cwnd += self.mtu;
            }
            if queued > 4. {
                self.cwnd = self.cwnd.saturating_sub(self.mtu);
            }
        }
        self.rate = 1.2 * self.window() as f64 / self.srtt;
    }

    fn bandwidth(&self) -> f64 {
        self.max_bw.iter().copied().fold(0., f64::max)
    }

    fn bbr(&mut self, now: Instant, sent: Stamp, flight: usize, round: bool, expired: bool) {
        // Use the slower of ACK delivery and actual send rate to reject ACK compression.
        let interval = now
            .saturating_duration_since(sent.delivered_at)
            .max(sent.sent.saturating_duration_since(sent.first))
            .as_secs_f64();
        let measured = (self.delivered - sent.delivered) as f64 / interval.max(0.000_001);
        let valid = !sent.limited || measured >= self.bandwidth();
        if round && valid {
            self.slot = (self.slot + 1) % self.max_bw.len();
            self.max_bw[self.slot] = 0.;
        }
        if valid {
            self.max_bw[self.slot] = self.max_bw[self.slot].max(measured);
        }
        let bw = self.bandwidth().max(self.mtu as f64 / self.min_rtt);
        let bdp = bw * self.min_rtt;
        let (startup, probe_gain, window_gain) = match self.id {
            2 => (2., 1.125, 1.5),
            3 => (3.25, 1.375, 2.5),
            _ => (HIGH, 1.25, 2.),
        };
        if self.phase == Phase::Startup && round && !sent.limited {
            if bw >= 1.25 * self.full_bw {
                self.full_bw = bw;
                self.plateau = 0;
            } else {
                self.plateau += 1;
                if self.plateau >= 3 {
                    self.phase = Phase::Drain;
                }
            }
        }
        if self.phase == Phase::Drain && flight as f64 <= bdp {
            // Different paths need not all enter the high-gain phase together.
            self.phase = Phase::ProbeBw(2 + (self.delivered as usize % 6));
            self.cycle = now;
        }
        if expired && self.phase != Phase::ProbeRtt {
            self.prior_window = self.cwnd;
            self.phase = Phase::ProbeRtt;
            self.probe_exit = None;
        }
        if self.phase == Phase::ProbeRtt {
            self.cwnd = 4 * self.mtu;
            self.rate = bw;
            if flight <= 4 * self.mtu && self.probe_exit.is_none() {
                self.probe_exit = Some(now + Duration::from_millis(200));
                self.probe_round = self.delivered + flight as u64;
            }
            if self.probe_exit.is_none_or(|t| t > now) || self.delivered <= self.probe_round {
                return;
            }
            self.cwnd = self.prior_window;
            self.phase = if self.plateau >= 3 {
                Phase::ProbeBw(2)
            } else {
                Phase::Startup
            };
            self.min_at = now;
            self.cycle = now;
        }
        if let Phase::ProbeBw(i) = self.phase {
            let elapsed = now.saturating_duration_since(self.cycle).as_secs_f64();
            if elapsed >= self.min_rtt || (i == 1 && flight as f64 <= bdp) {
                self.phase = Phase::ProbeBw((i + 1) % 8);
                self.cycle = now;
            }
        }
        let gain = match self.phase {
            Phase::Startup => startup,
            Phase::Drain => 1. / startup,
            Phase::ProbeBw(0) => probe_gain,
            Phase::ProbeBw(1) => 2. - probe_gain,
            _ => 1.,
        };
        let target = (window_gain * bdp) as usize + 3 * self.mtu;
        if self.phase == Phase::Startup {
            self.rate = self.rate.max(bw * gain);
            self.cwnd += self.batch;
        } else {
            self.rate = bw * gain;
            self.cwnd = (self.cwnd + self.batch).min(target);
        }
        if self.recovery_until.is_some_and(|t| now < t) {
            self.cwnd = self.cwnd.min(flight + self.batch.max(self.mtu));
        }
    }
}

impl RateControl for Sender {
    fn window(&self) -> usize {
        self.cwnd.clamp(4 * self.mtu, MAX_WINDOW)
    }
    fn mtu(&mut self, mtu: usize) {
        if mtu < self.mtu {
            self.cwnd = self.cwnd.min(10 * mtu);
        }
        self.mtu = mtu;
    }
    fn next_send(&self) -> Instant {
        self.next
    }
    fn reset(&mut self, mtu: usize, now: Instant) {
        *self = Self::new(self.id, mtu, now);
    }
    fn sent(&mut self, id: u64, size: usize, now: Instant, flight: usize) {
        // Virtual clock. Allow up to 1 ms of scheduler jitter but never save
        // more than 64 KiB of burst credit during an idle period.
        let rate = self.rate.clamp(1_000., 100_000_000_000.);
        let credit = Duration::from_secs_f64((0.001_f64).min(65536. / rate));
        self.next = self.next.max(now.checked_sub(credit).unwrap_or(now))
            + Duration::from_secs_f64(size as f64 / rate);
        if flight == 0 {
            self.first_sent = now;
            self.delivered_at = now;
        }
        let limited = flight == 0 && self.delivered != 0 && self.batch == 0;
        self.pending.insert(
            id,
            Stamp {
                bytes: size,
                sent: now,
                first: self.first_sent,
                delivered: self.delivered,
                delivered_at: self.delivered_at,
                limited,
            },
        );
    }
    fn retire(&mut self, id: u64, ack: bool) {
        if let Some(s) = self.pending.remove(&id)
            && ack
        {
            self.batch += s.bytes;
            if self
                .sample
                .is_none_or(|prev| (s.delivered, s.sent) > (prev.delivered, prev.sent))
            {
                self.sample = Some(s);
            }
        }
    }
    fn acked(&mut self, now: Instant, rtt: Duration, srtt: Duration, flight: usize) {
        let Some(s) = self.sample.take() else {
            return;
        };
        let round = s.delivered >= self.round_end;
        self.delivered += self.batch as u64;
        if round {
            self.round_end = self.delivered + flight as u64;
        }
        self.srtt = srtt.as_secs_f64().clamp(0.000_1, 60.);
        let rtt = rtt.as_secs_f64().clamp(0.000_1, 60.);
        let expired = now.saturating_duration_since(self.min_at) >= Duration::from_secs(10);
        if rtt < self.min_rtt || expired {
            self.min_rtt = rtt;
            self.min_at = now;
        }
        if self.id > COMPENSATE {
            self.brutal(now, self.batch as u64, 0);
        } else if self.id == VEGAS {
            self.vegas(round, self.batch);
        } else {
            self.bbr(now, s, flight, round, expired);
        }
        self.cwnd = self.window();
        self.delivered_at = now;
        self.first_sent = s.sent;
        self.batch = 0;
    }
    fn lost(&mut self, now: Instant, bytes: usize, ecn: bool) -> bool {
        if self.id > COMPENSATE {
            // ECN marks aren't packet loss. Never compensate for congestion marks.
            if !ecn {
                self.brutal(now, 0, bytes as u64);
            }
            return false;
        }
        if self.recovery_until.is_some_and(|t| t > now) {
            return false;
        }
        self.recovery_until = Some(now + Duration::from_secs_f64(self.srtt));
        let prev = self.cwnd;
        if self.id == VEGAS {
            self.vegas_slow = false;
            self.cwnd /= 2;
        } else {
            self.cwnd = self.cwnd.saturating_sub(bytes.max(self.mtu));
            if self.phase == Phase::Startup && (ecn || bytes > prev / 10) {
                self.phase = Phase::Drain;
                self.plateau = 3;
            }
        }
        self.cwnd = self.window();
        self.cwnd < prev
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const RTT: Duration = Duration::from_millis(40);
    #[test]
    fn bounded_profiles() {
        for name in [
            "bbr",
            "bbr-conservative",
            "bbr-aggressive",
            "brutal:1",
            "brutal:10000",
            "brutal-fixed:1",
            "brutal-fixed:10000",
            "vegas",
        ] {
            let id = policy(name).unwrap();
            let s = Sender::new(id, 1200, Instant::now());
            if name.starts_with("brutal") {
                assert_eq!(
                    s.rate,
                    if name.ends_with(":1") {
                        125_000.
                    } else {
                        1_250_000_000.
                    }
                );
            }
        }
        for name in [
            "brutal",
            "brutal:0",
            "brutal:1.0",
            "brutal:+5",
            "brutal:02",
            "brutal-fixed:10001",
            "bbr:2",
            "bbr3",
        ] {
            assert_eq!(policy(name), None);
        }
    }

    #[test]
    fn pacing_and_rolling_loss() {
        let start = Instant::now();
        for name in ["brutal:10", "brutal-fixed:10"] {
            let mut s = Sender::new(policy(name).unwrap(), 1250, start);
            for i in 0..100 {
                s.sent(i, 1250, start, 1250 * i as usize);
            }
            assert_eq!(s.next_send() - start, Duration::from_millis(100));
            for i in 0..100 {
                s.retire(i, i < 60);
            }
            s.acked(start + RTT, RTT, RTT, 0);
            s.lost(start + RTT, 1250 * 40, false);
            assert_eq!(
                s.rate,
                if name == "brutal:10" {
                    1_562_500.
                } else {
                    1_250_000.
                }
            );
            assert!(s.pending.is_empty());
            s.brutal(start + Duration::from_secs(5), 1250, 0);
            assert_eq!(s.rate, 1_250_000.);
            s.reset(1200, start + Duration::from_secs(10));
            assert_eq!(s.window(), 12_000);
        }
    }

    #[test]
    fn bbr_finds_plateau_drains_and_refreshes_rtt() {
        for id in 1..=3 {
            let start = Instant::now();
            let mut s = Sender::new(id, 1200, start);
            let mut now = start;
            for step in 0..7 {
                s.sent(step, 1200, now, 1200);
                s.retire(step, true);
                now += RTT;
                s.acked(now, RTT, RTT, 0);
            }
            assert!(matches!(s.phase, Phase::ProbeBw(_)));
            assert!((s.bandwidth() - 30_000.).abs() < 1.);
            assert_eq!(s.plateau, 3);
            s.sent(17, 1200, now, 1200);
            s.retire(17, true);
            now += Duration::from_secs(11);
            s.acked(now, RTT, RTT, 0);
            assert_eq!(s.phase, Phase::ProbeRtt);
            assert_eq!(s.window(), 4800);
            s.sent(18, 1200, now, 0);
            s.retire(18, true);
            s.acked(now + Duration::from_millis(201), RTT, RTT, 0);
            assert!(matches!(s.phase, Phase::ProbeBw(_)));
        }
    }

    #[test]
    fn vegas_yields_to_a_growing_queue() {
        let now = Instant::now();
        let mut s = Sender::new(VEGAS, 1200, now);
        s.min_rtt = 0.01;
        s.srtt = 0.05;
        s.vegas(true, 1200);
        assert_eq!(s.window(), 10800);
        assert!(s.lost(now, 0, true));
        assert!(!s.lost(now, 1200, false));
    }
}
