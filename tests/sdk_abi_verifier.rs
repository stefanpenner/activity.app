//! Mechanical SDK ABI verifier: compiles a tiny C oracle against the installed
//! macOS SDK headers and verifies `sizeof` and `offsetof` of every consumed
//! field in `activity_core::tcb::ffi_guard`.

use activity_core::tcb::ffi_guard::*;
use std::collections::HashMap;
use std::mem::{align_of, offset_of, size_of};
use std::process::Command;

#[test]
fn verify_all_kernel_structs_against_macos_sdk() {
    let c_src = r#"
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/proc_info.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <mach/vm_statistics.h>
#include <mach/host_info.h>
#include <mach/processor_info.h>
#include <mach/machine.h>
#include <net/if.h>
#include <net/route.h>

#define S(t) printf("size:%s=%zu\n", #t, sizeof(t))
#define A(t) printf("align:%s=%zu\n", #t, _Alignof(t))
#define O(t, f) printf("off:%s.%s=%zu\n", #t, #f, offsetof(t, f))
#define C(name) printf("const:%s=%lld\n", #name, (long long)(name))

int main(void) {
    S(struct rusage_info_v6);
    A(struct rusage_info_v6);
    O(struct rusage_info_v6, ri_uuid);
    O(struct rusage_info_v6, ri_user_time);
    O(struct rusage_info_v6, ri_system_time);
    O(struct rusage_info_v6, ri_pkg_idle_wkups);
    O(struct rusage_info_v6, ri_interrupt_wkups);
    O(struct rusage_info_v6, ri_pageins);
    O(struct rusage_info_v6, ri_wired_size);
    O(struct rusage_info_v6, ri_resident_size);
    O(struct rusage_info_v6, ri_phys_footprint);
    O(struct rusage_info_v6, ri_proc_start_abstime);
    O(struct rusage_info_v6, ri_diskio_bytesread);
    O(struct rusage_info_v6, ri_diskio_byteswritten);
    O(struct rusage_info_v6, ri_cpu_time_qos_default);
    O(struct rusage_info_v6, ri_logical_writes);
    O(struct rusage_info_v6, ri_lifetime_max_phys_footprint);
    O(struct rusage_info_v6, ri_instructions);
    O(struct rusage_info_v6, ri_cycles);
    O(struct rusage_info_v6, ri_runnable_time);
    O(struct rusage_info_v6, ri_user_ptime);
    O(struct rusage_info_v6, ri_system_ptime);
    O(struct rusage_info_v6, ri_energy_nj);
    O(struct rusage_info_v6, ri_penergy_nj);
    O(struct rusage_info_v6, ri_neural_footprint);

    S(struct proc_bsdinfo);
    A(struct proc_bsdinfo);
    O(struct proc_bsdinfo, pbi_flags);
    O(struct proc_bsdinfo, pbi_status);
    O(struct proc_bsdinfo, pbi_pid);
    O(struct proc_bsdinfo, pbi_ppid);
    O(struct proc_bsdinfo, pbi_uid);
    O(struct proc_bsdinfo, pbi_nfiles);
    O(struct proc_bsdinfo, pbi_pgid);
    O(struct proc_bsdinfo, pbi_comm);
    O(struct proc_bsdinfo, pbi_name);
    O(struct proc_bsdinfo, pbi_start_tvsec);
    O(struct proc_bsdinfo, pbi_start_tvusec);

    S(struct proc_taskinfo);
    A(struct proc_taskinfo);
    O(struct proc_taskinfo, pti_virtual_size);
    O(struct proc_taskinfo, pti_resident_size);
    O(struct proc_taskinfo, pti_total_user);
    O(struct proc_taskinfo, pti_total_system);
    O(struct proc_taskinfo, pti_faults);
    O(struct proc_taskinfo, pti_pageins);
    O(struct proc_taskinfo, pti_cow_faults);
    O(struct proc_taskinfo, pti_messages_sent);
    O(struct proc_taskinfo, pti_messages_received);
    O(struct proc_taskinfo, pti_syscalls_mach);
    O(struct proc_taskinfo, pti_syscalls_unix);
    O(struct proc_taskinfo, pti_csw);
    O(struct proc_taskinfo, pti_threadnum);
    O(struct proc_taskinfo, pti_numrunning);

    S(struct proc_taskallinfo);
    A(struct proc_taskallinfo);
    O(struct proc_taskallinfo, pbsd);
    O(struct proc_taskallinfo, ptinfo);

    S(struct proc_archinfo);
    A(struct proc_archinfo);
    O(struct proc_archinfo, p_cputype);
    O(struct proc_archinfo, p_cpusubtype);

    S(struct proc_fdinfo);
    A(struct proc_fdinfo);
    O(struct proc_fdinfo, proc_fd);
    O(struct proc_fdinfo, proc_fdtype);

    S(struct xsw_usage);
    A(struct xsw_usage);
    O(struct xsw_usage, xsu_total);
    O(struct xsw_usage, xsu_avail);
    O(struct xsw_usage, xsu_used);
    O(struct xsw_usage, xsu_pagesize);
    O(struct xsw_usage, xsu_encrypted);

    S(struct vm_statistics64);
    A(struct vm_statistics64);
    O(struct vm_statistics64, free_count);
    O(struct vm_statistics64, active_count);
    O(struct vm_statistics64, inactive_count);
    O(struct vm_statistics64, wire_count);
    O(struct vm_statistics64, purgeable_count);
    O(struct vm_statistics64, speculative_count);
    O(struct vm_statistics64, internal_page_count);
    O(struct vm_statistics64, external_page_count);
    O(struct vm_statistics64, compressor_page_count);

    S(struct kinfo_proc);
    A(struct kinfo_proc);
    O(struct kinfo_proc, kp_proc.p_starttime);
    O(struct kinfo_proc, kp_proc.p_starttime.tv_sec);
    O(struct kinfo_proc, kp_proc.p_starttime.tv_usec);
    O(struct kinfo_proc, kp_proc.p_flag);
    O(struct kinfo_proc, kp_proc.p_stat);
    O(struct kinfo_proc, kp_proc.p_pid);
    O(struct kinfo_proc, kp_proc.p_comm);
    O(struct kinfo_proc, kp_eproc.e_ppid);
    O(struct kinfo_proc, kp_eproc.e_pgid);
    O(struct kinfo_proc, kp_eproc.e_ucred.cr_uid);

    S(struct if_msghdr2);
    A(struct if_msghdr2);
    O(struct if_msghdr2, ifm_msglen);
    O(struct if_msghdr2, ifm_type);
    O(struct if_msghdr2, ifm_flags);
    O(struct if_msghdr2, ifm_index);
    O(struct if_msghdr2, ifm_data);
    O(struct if_msghdr2, ifm_data.ifi_ipackets);
    O(struct if_msghdr2, ifm_data.ifi_opackets);
    O(struct if_msghdr2, ifm_data.ifi_ibytes);
    O(struct if_msghdr2, ifm_data.ifi_obytes);

    C(RUSAGE_INFO_V6);
    C(PROC_PIDLISTFDS);
    C(PROC_PIDTASKALLINFO);
    C(PROC_PIDTBSDINFO);
    C(PROC_PIDVNODEPATHINFO);
    C(PROC_PIDARCHINFO);
    C(PROC_PIDFDVNODEPATHINFO);
    C(PROC_PIDFDSOCKETINFO);
    C(PROC_PIDFDPIPEINFO);
    C(PROX_FDTYPE_VNODE);
    C(PROX_FDTYPE_SOCKET);
    C(PROX_FDTYPE_KQUEUE);
    C(PROX_FDTYPE_PIPE);
    C(PROX_FDTYPE_FSEVENTS);
    C(CPU_STATE_USER);
    C(CPU_STATE_SYSTEM);
    C(CPU_STATE_IDLE);
    C(CPU_STATE_NICE);
    C(CPU_STATE_MAX);
    C(PROCESSOR_CPU_LOAD_INFO);
    C(HOST_VM_INFO64);
    C(P_TRANSLATED);
    C(SZOMB);
    C(SSTOP);
    C(CPU_TYPE_X86_64);
    C(CPU_TYPE_ARM64);
    C(NET_RT_IFLIST2);
    C(RTM_IFINFO2);

    return 0;
}
"#;

    let tmp_dir = std::env::temp_dir();
    let c_path = tmp_dir.join(format!("activity_sdk_oracle_{}.c", std::process::id()));
    let bin_path = tmp_dir.join(format!("activity_sdk_oracle_{}", std::process::id()));
    std::fs::write(&c_path, c_src).expect("write oracle C source");

    let status = Command::new("xcrun")
        .args(["clang", "-O2", "-o"])
        .arg(&bin_path)
        .arg(&c_path)
        .status()
        .expect("invoke xcrun clang");
    assert!(status.success(), "xcrun clang failed to compile SDK oracle");

    let output = Command::new(&bin_path).output().expect("run SDK oracle");
    let _ = std::fs::remove_file(&c_path);
    let _ = std::fs::remove_file(&bin_path);
    assert!(output.status.success(), "SDK oracle exited non-zero");

    let stdout = String::from_utf8(output.stdout).expect("utf8 oracle output");
    let mut map: HashMap<String, i64> = HashMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.parse().expect("parse i64"));
        }
    }

    let check_size = |name: &str, actual: usize| {
        let expected = *map
            .get(&format!("size:{name}"))
            .unwrap_or_else(|| panic!("missing oracle size for {name}")) as usize;
        assert_eq!(actual, expected, "sizeof({name}) mismatch: rust={actual}, sdk={expected}");
    };
    let check_align = |name: &str, actual: usize| {
        let expected = *map
            .get(&format!("align:{name}"))
            .unwrap_or_else(|| panic!("missing oracle align for {name}")) as usize;
        assert_eq!(actual, expected, "alignof({name}) mismatch: rust={actual}, sdk={expected}");
    };
    let check_off = |name: &str, actual: usize| {
        let expected = *map
            .get(&format!("off:{name}"))
            .unwrap_or_else(|| panic!("missing oracle offset for {name}")) as usize;
        assert_eq!(actual, expected, "offsetof({name}) mismatch: rust={actual}, sdk={expected}");
    };
    let check_const = |name: &str, actual: i64| {
        let expected = *map
            .get(&format!("const:{name}"))
            .unwrap_or_else(|| panic!("missing oracle const for {name}"));
        assert_eq!(actual, expected, "const {name} mismatch: rust={actual}, sdk={expected}");
    };

    check_size("struct rusage_info_v6", size_of::<RusageInfoV6>());
    check_align("struct rusage_info_v6", align_of::<RusageInfoV6>());
    check_off("struct rusage_info_v6.ri_uuid", offset_of!(RusageInfoV6, ri_uuid));
    check_off("struct rusage_info_v6.ri_user_time", offset_of!(RusageInfoV6, ri_user_time));
    check_off("struct rusage_info_v6.ri_system_time", offset_of!(RusageInfoV6, ri_system_time));
    check_off("struct rusage_info_v6.ri_pkg_idle_wkups", offset_of!(RusageInfoV6, ri_pkg_idle_wkups));
    check_off("struct rusage_info_v6.ri_interrupt_wkups", offset_of!(RusageInfoV6, ri_interrupt_wkups));
    check_off("struct rusage_info_v6.ri_pageins", offset_of!(RusageInfoV6, ri_pageins));
    check_off("struct rusage_info_v6.ri_wired_size", offset_of!(RusageInfoV6, ri_wired_size));
    check_off("struct rusage_info_v6.ri_resident_size", offset_of!(RusageInfoV6, ri_resident_size));
    check_off("struct rusage_info_v6.ri_phys_footprint", offset_of!(RusageInfoV6, ri_phys_footprint));
    check_off("struct rusage_info_v6.ri_proc_start_abstime", offset_of!(RusageInfoV6, ri_proc_start_abstime));
    check_off("struct rusage_info_v6.ri_diskio_bytesread", offset_of!(RusageInfoV6, ri_diskio_bytesread));
    check_off("struct rusage_info_v6.ri_diskio_byteswritten", offset_of!(RusageInfoV6, ri_diskio_byteswritten));
    check_off("struct rusage_info_v6.ri_cpu_time_qos_default", offset_of!(RusageInfoV6, ri_cpu_time_qos));
    check_off("struct rusage_info_v6.ri_logical_writes", offset_of!(RusageInfoV6, ri_logical_writes));
    check_off("struct rusage_info_v6.ri_lifetime_max_phys_footprint", offset_of!(RusageInfoV6, ri_lifetime_max_phys_footprint));
    check_off("struct rusage_info_v6.ri_instructions", offset_of!(RusageInfoV6, ri_instructions));
    check_off("struct rusage_info_v6.ri_cycles", offset_of!(RusageInfoV6, ri_cycles));
    check_off("struct rusage_info_v6.ri_runnable_time", offset_of!(RusageInfoV6, ri_runnable_time));
    check_off("struct rusage_info_v6.ri_user_ptime", offset_of!(RusageInfoV6, ri_user_ptime));
    check_off("struct rusage_info_v6.ri_system_ptime", offset_of!(RusageInfoV6, ri_system_ptime));
    check_off("struct rusage_info_v6.ri_energy_nj", offset_of!(RusageInfoV6, ri_energy_nj));
    check_off("struct rusage_info_v6.ri_penergy_nj", offset_of!(RusageInfoV6, ri_penergy_nj));
    check_off("struct rusage_info_v6.ri_neural_footprint", offset_of!(RusageInfoV6, ri_neural_footprint));

    check_size("struct proc_bsdinfo", size_of::<ProcBsdInfo>());
    check_align("struct proc_bsdinfo", align_of::<ProcBsdInfo>());
    check_off("struct proc_bsdinfo.pbi_flags", offset_of!(ProcBsdInfo, pbi_flags));
    check_off("struct proc_bsdinfo.pbi_status", offset_of!(ProcBsdInfo, pbi_status));
    check_off("struct proc_bsdinfo.pbi_pid", offset_of!(ProcBsdInfo, pbi_pid));
    check_off("struct proc_bsdinfo.pbi_ppid", offset_of!(ProcBsdInfo, pbi_ppid));
    check_off("struct proc_bsdinfo.pbi_uid", offset_of!(ProcBsdInfo, pbi_uid));
    check_off("struct proc_bsdinfo.pbi_nfiles", offset_of!(ProcBsdInfo, pbi_nfiles));
    check_off("struct proc_bsdinfo.pbi_pgid", offset_of!(ProcBsdInfo, pbi_pgid));
    check_off("struct proc_bsdinfo.pbi_comm", offset_of!(ProcBsdInfo, pbi_comm));
    check_off("struct proc_bsdinfo.pbi_name", offset_of!(ProcBsdInfo, pbi_name));
    check_off("struct proc_bsdinfo.pbi_start_tvsec", offset_of!(ProcBsdInfo, pbi_start_tvsec));
    check_off("struct proc_bsdinfo.pbi_start_tvusec", offset_of!(ProcBsdInfo, pbi_start_tvusec));

    check_size("struct proc_taskinfo", size_of::<ProcTaskInfo>());
    check_align("struct proc_taskinfo", align_of::<ProcTaskInfo>());
    check_off("struct proc_taskinfo.pti_virtual_size", offset_of!(ProcTaskInfo, pti_virtual_size));
    check_off("struct proc_taskinfo.pti_resident_size", offset_of!(ProcTaskInfo, pti_resident_size));
    check_off("struct proc_taskinfo.pti_total_user", offset_of!(ProcTaskInfo, pti_total_user));
    check_off("struct proc_taskinfo.pti_total_system", offset_of!(ProcTaskInfo, pti_total_system));
    check_off("struct proc_taskinfo.pti_faults", offset_of!(ProcTaskInfo, pti_faults));
    check_off("struct proc_taskinfo.pti_pageins", offset_of!(ProcTaskInfo, pti_pageins));
    check_off("struct proc_taskinfo.pti_cow_faults", offset_of!(ProcTaskInfo, pti_cow_faults));
    check_off("struct proc_taskinfo.pti_messages_sent", offset_of!(ProcTaskInfo, pti_messages_sent));
    check_off("struct proc_taskinfo.pti_messages_received", offset_of!(ProcTaskInfo, pti_messages_received));
    check_off("struct proc_taskinfo.pti_syscalls_mach", offset_of!(ProcTaskInfo, pti_syscalls_mach));
    check_off("struct proc_taskinfo.pti_syscalls_unix", offset_of!(ProcTaskInfo, pti_syscalls_unix));
    check_off("struct proc_taskinfo.pti_csw", offset_of!(ProcTaskInfo, pti_csw));
    check_off("struct proc_taskinfo.pti_threadnum", offset_of!(ProcTaskInfo, pti_threadnum));
    check_off("struct proc_taskinfo.pti_numrunning", offset_of!(ProcTaskInfo, pti_numrunning));

    check_size("struct proc_taskallinfo", size_of::<ProcTaskAllInfo>());
    check_align("struct proc_taskallinfo", align_of::<ProcTaskAllInfo>());
    check_off("struct proc_taskallinfo.pbsd", offset_of!(ProcTaskAllInfo, pbsd));
    check_off("struct proc_taskallinfo.ptinfo", offset_of!(ProcTaskAllInfo, ptinfo));

    check_size("struct proc_archinfo", size_of::<ProcArchInfo>());
    check_align("struct proc_archinfo", align_of::<ProcArchInfo>());
    check_off("struct proc_archinfo.p_cputype", offset_of!(ProcArchInfo, p_cputype));
    check_off("struct proc_archinfo.p_cpusubtype", offset_of!(ProcArchInfo, p_cpusubtype));

    check_size("struct proc_fdinfo", size_of::<ProcFdInfo>());
    check_align("struct proc_fdinfo", align_of::<ProcFdInfo>());
    check_off("struct proc_fdinfo.proc_fd", offset_of!(ProcFdInfo, proc_fd));
    check_off("struct proc_fdinfo.proc_fdtype", offset_of!(ProcFdInfo, proc_fdtype));

    check_size("struct xsw_usage", size_of::<XswUsage>());
    check_align("struct xsw_usage", align_of::<XswUsage>());
    check_off("struct xsw_usage.xsu_total", offset_of!(XswUsage, xsu_total));
    check_off("struct xsw_usage.xsu_avail", offset_of!(XswUsage, xsu_avail));
    check_off("struct xsw_usage.xsu_used", offset_of!(XswUsage, xsu_used));
    check_off("struct xsw_usage.xsu_pagesize", offset_of!(XswUsage, xsu_pagesize));
    check_off("struct xsw_usage.xsu_encrypted", offset_of!(XswUsage, xsu_encrypted));

    check_size("struct vm_statistics64", size_of::<libc::vm_statistics64>());
    check_align("struct vm_statistics64", align_of::<libc::vm_statistics64>());
    check_size("struct kinfo_proc", size_of::<KinfoProc>());
    check_align("struct kinfo_proc", align_of::<KinfoProc>());
    check_off("struct kinfo_proc.kp_proc.p_starttime.tv_sec", offset_of!(KinfoProc, p_starttime_sec));
    check_off("struct kinfo_proc.kp_proc.p_starttime.tv_usec", offset_of!(KinfoProc, p_starttime_usec));
    check_off("struct kinfo_proc.kp_proc.p_flag", offset_of!(KinfoProc, p_flag));
    check_off("struct kinfo_proc.kp_proc.p_stat", offset_of!(KinfoProc, p_stat));
    check_off("struct kinfo_proc.kp_proc.p_pid", offset_of!(KinfoProc, p_pid));
    check_off("struct kinfo_proc.kp_proc.p_comm", offset_of!(KinfoProc, p_comm));
    check_off("struct kinfo_proc.kp_eproc.e_ucred.cr_uid", offset_of!(KinfoProc, cr_uid));
    check_off("struct kinfo_proc.kp_eproc.e_ppid", offset_of!(KinfoProc, e_ppid));
    check_off("struct kinfo_proc.kp_eproc.e_pgid", offset_of!(KinfoProc, e_pgid));
    check_size("struct if_msghdr2", size_of::<IfMsghdr2>());
    check_align("struct if_msghdr2", align_of::<IfMsghdr2>());
    check_off("struct if_msghdr2.ifm_msglen", offset_of!(IfMsghdr2, ifm_msglen));
    check_off("struct if_msghdr2.ifm_type", offset_of!(IfMsghdr2, ifm_type));
    check_off("struct if_msghdr2.ifm_flags", offset_of!(IfMsghdr2, ifm_flags));
    check_off("struct if_msghdr2.ifm_index", offset_of!(IfMsghdr2, ifm_index));
    check_off("struct if_msghdr2.ifm_data", offset_of!(IfMsghdr2, ifm_data));

    check_const("RUSAGE_INFO_V6", RUSAGE_INFO_V6 as i64);
    check_const("PROC_PIDLISTFDS", PROC_PIDLISTFDS as i64);
    check_const("PROC_PIDTASKALLINFO", PROC_PIDTASKALLINFO as i64);
    check_const("PROC_PIDTBSDINFO", PROC_PIDTBSDINFO as i64);
    check_const("PROC_PIDVNODEPATHINFO", PROC_PIDVNODEPATHINFO as i64);
    check_const("PROC_PIDARCHINFO", PROC_PIDARCHINFO as i64);
    check_const("PROC_PIDFDVNODEPATHINFO", PROC_PIDFDVNODEPATHINFO as i64);
    check_const("PROC_PIDFDSOCKETINFO", PROC_PIDFDSOCKETINFO as i64);
    check_const("PROC_PIDFDPIPEINFO", PROC_PIDFDPIPEINFO as i64);
    check_const("PROX_FDTYPE_VNODE", PROX_FDTYPE_VNODE as i64);
    check_const("PROX_FDTYPE_SOCKET", PROX_FDTYPE_SOCKET as i64);
    check_const("PROX_FDTYPE_KQUEUE", PROX_FDTYPE_KQUEUE as i64);
    check_const("PROX_FDTYPE_PIPE", PROX_FDTYPE_PIPE as i64);
    check_const("PROX_FDTYPE_FSEVENTS", PROX_FDTYPE_FSEVENTS as i64);
    check_const("CPU_STATE_USER", CPU_STATE_USER as i64);
    check_const("CPU_STATE_SYSTEM", CPU_STATE_SYSTEM as i64);
    check_const("CPU_STATE_IDLE", CPU_STATE_IDLE as i64);
    check_const("CPU_STATE_NICE", CPU_STATE_NICE as i64);
    check_const("CPU_STATE_MAX", CPU_STATE_MAX as i64);
    check_const("PROCESSOR_CPU_LOAD_INFO", PROCESSOR_CPU_LOAD_INFO as i64);
    check_const("HOST_VM_INFO64", HOST_VM_INFO64 as i64);
    check_const("P_TRANSLATED", P_TRANSLATED as i64);
    check_const("SZOMB", SZOMB as i64);
    check_const("SSTOP", SSTOP as i64);
    check_const("CPU_TYPE_X86_64", CPU_TYPE_X86_64 as i64);
    check_const("CPU_TYPE_ARM64", CPU_TYPE_ARM64 as i64);
    check_const("NET_RT_IFLIST2", NET_RT_IFLIST2 as i64);
    check_const("RTM_IFINFO2", RTM_IFINFO2 as i64);
}
