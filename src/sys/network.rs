//! System-wide network throughput & packet collector via `sysctl(NET_RT_IFLIST2)`.
//! Owns its own previous observation timestamp and invalidates cleanly when masked off.

use crate::model::SystemNetworkStats;
use crate::tcb::ffi_guard::{IfMsghdr2, MAX_KERNEL_BUF_BYTES, NET_RT_IFLIST2, RTM_IFINFO2};
use crate::tcb::math::safe_delta_rate;
use std::collections::HashMap;
use std::ffi::CStr;
use std::mem::size_of;

#[derive(Copy, Clone, Debug, Default)]
pub struct NetTotals {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub struct NetworkCollector {
    buf: Vec<u8>,
    if_name_cache: HashMap<u16, String>,
    prev: Option<(u64, NetTotals)>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(16 * 1024),
            if_name_cache: HashMap::new(),
            prev: None,
        }
    }

    /// Invalidates baseline without issuing a sysctl; next enabled read seeds cleanly.
    pub fn invalidate_baseline(&mut self) {
        self.prev = None;
    }

    fn is_physical_counted_iface(&mut self, index: u16, flags: i32) -> bool {
        if (flags & libc::IFF_LOOPBACK) != 0 || (flags & libc::IFF_UP) == 0 {
            return false;
        }
        let name = self.if_name_cache.entry(index).or_insert_with(|| {
            let mut nbuf = [0 as libc::c_char; libc::IFNAMSIZ];
            let p = unsafe { libc::if_indextoname(index as u32, nbuf.as_mut_ptr()) };
            if p.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
            }
        });
        !(name.is_empty()
            || name.starts_with("lo")
            || name.starts_with("utun")
            || name.starts_with("awdl")
            || name.starts_with("llw")
            || name.starts_with("bridge")
            || name.starts_with("ap")
            || name.starts_with("anpi")
            || name.starts_with("gif")
            || name.starts_with("stf"))
    }

    fn read_totals(&mut self) -> NetTotals {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0];
        let mut len: usize = 0;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
            || len == 0
            || len > MAX_KERNEL_BUF_BYTES
        {
            return NetTotals::default();
        }
        let cap = (len + 4096).min(MAX_KERNEL_BUF_BYTES);
        if self.buf.len() < cap {
            self.buf.resize(cap, 0);
        }
        let mut actual_len = self.buf.len();
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                self.buf.as_mut_ptr().cast(),
                &mut actual_len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return NetTotals::default();
        }

        let mut totals = NetTotals::default();
        let mut offset = 0usize;
        let min_hdr = size_of::<IfMsghdr2>();
        while offset + 4 <= actual_len {
            let msglen = u16::from_ne_bytes([self.buf[offset], self.buf[offset + 1]]) as usize;
            if msglen < 4 || offset + msglen > actual_len {
                break;
            }
            let msg_type = self.buf[offset + 3];
            if msg_type == RTM_IFINFO2 && msglen >= min_hdr {
                let hdr: IfMsghdr2 = unsafe {
                    std::ptr::read_unaligned(self.buf.as_ptr().add(offset) as *const IfMsghdr2)
                };
                let idx = hdr.ifm_index;
                let flags = hdr.ifm_flags;
                if self.is_physical_counted_iface(idx, flags) {
                    let d = hdr.ifm_data;
                    totals.packets_in = totals.packets_in.saturating_add(d.ifi_ipackets);
                    totals.packets_out = totals.packets_out.saturating_add(d.ifi_opackets);
                    totals.bytes_in = totals.bytes_in.saturating_add(d.ifi_ibytes);
                    totals.bytes_out = totals.bytes_out.saturating_add(d.ifi_obytes);
                }
            }
            offset += msglen;
        }
        totals
    }

    pub fn sample(&mut self, now_abs_ns: u64, per_proc_available: bool) -> SystemNetworkStats {
        let curr = self.read_totals();
        let (pin_s, pout_s, down_s, up_s) = if let Some((prev_ns, prev)) = self.prev {
            let dt_ns = now_abs_ns.saturating_sub(prev_ns);
            (
                safe_delta_rate(prev.packets_in, curr.packets_in, dt_ns).unwrap_or(0.0),
                safe_delta_rate(prev.packets_out, curr.packets_out, dt_ns).unwrap_or(0.0),
                safe_delta_rate(prev.bytes_in, curr.bytes_in, dt_ns).unwrap_or(0.0),
                safe_delta_rate(prev.bytes_out, curr.bytes_out, dt_ns).unwrap_or(0.0),
            )
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };
        let stats = SystemNetworkStats {
            packets_in: curr.packets_in,
            packets_out: curr.packets_out,
            data_received_bytes: curr.bytes_in,
            data_sent_bytes: curr.bytes_out,
            packets_in_per_sec: pin_s,
            packets_out_per_sec: pout_s,
            download_bytes_per_sec: down_s,
            upload_bytes_per_sec: up_s,
            per_proc_available,
        };
        self.prev = Some((now_abs_ns, curr));
        stats
    }
}
