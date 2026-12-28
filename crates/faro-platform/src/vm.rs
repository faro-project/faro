//! The part of the virtual-machine context signal
//! (`TamperSignal::VirtualMachine`) that Windows and Linux share: which
//! firmware is a virtual platform's, and what the processor says of a
//! hypervisor. Each OS crate reads the firmware's strings itself.

/// Firmware vendor/product fragments of virtual platforms (lowercase).
const VIRTUAL_FIRMWARE: &[&str] = &[
    "vmware",
    "virtualbox",
    "innotek",
    "qemu",
    "kvm",
    "parallels",
    "xen",
    "bochs",
    "bhyve",
    "virtual machine",
    "amazon ec2",
    "google compute engine",
];

/// Whether the BIOS manufacturer or product name is a virtual platform.
pub fn bios_looks_virtual(manufacturer: &str, product: &str) -> bool {
    let m = manufacturer.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    VIRTUAL_FIRMWARE
        .iter()
        .any(|k| m.contains(k) || p.contains(k))
}

/// Decide from CPUID values whether we are a guest (see the Windows crate's `tamper` docs).
/// `leaf1_ecx` is CPUID 1's ECX, `vendor` the 12-byte vendor of leaf
/// 0x40000000, `hv_features_ebx` Hyper-V's leaf 0x40000003 EBX.
pub fn guest_from_cpuid(leaf1_ecx: u32, vendor: &[u8; 12], hv_features_ebx: u32) -> bool {
    let hypervisor = leaf1_ecx & (1 << 31) != 0;
    if !hypervisor {
        return false;
    }
    if vendor == b"Microsoft Hv" {
        // CreatePartitions: only the root partition (the host) has it.
        return hv_features_ebx & 1 == 0;
    }
    true
}

/// CPUID's view (x86 only; `false` elsewhere).
pub fn cpuid_says_guest() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;
        #[allow(unused_unsafe)]
        // SAFETY: CPUID is available on every x86 CPU Faro runs on;
        // hypervisor leaves are defined whenever the hypervisor bit is set
        // and are only read then.
        unsafe {
            let l1 = __cpuid(1);
            if l1.ecx & (1 << 31) == 0 {
                return false;
            }
            let v = __cpuid(0x4000_0000);
            let mut vendor = [0u8; 12];
            vendor[..4].copy_from_slice(&v.ebx.to_le_bytes());
            vendor[4..8].copy_from_slice(&v.ecx.to_le_bytes());
            vendor[8..].copy_from_slice(&v.edx.to_le_bytes());
            let features = if v.eax >= 0x4000_0003 {
                __cpuid(0x4000_0003).ebx
            } else {
                0
            };
            guest_from_cpuid(l1.ecx, &vendor, features)
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_of_hyper_v_is_no_guest() {
        const HYPERVISOR: u32 = 1 << 31;
        assert!(!guest_from_cpuid(0, b"KVMKVMKVM\0\0\0", 0));
        assert!(guest_from_cpuid(HYPERVISOR, b"KVMKVMKVM\0\0\0", 0));
        assert!(guest_from_cpuid(HYPERVISOR, b"Microsoft Hv", 0));
        assert!(!guest_from_cpuid(HYPERVISOR, b"Microsoft Hv", 1));
    }

    #[test]
    fn firmware() {
        assert!(bios_looks_virtual("QEMU", "Standard PC (Q35 + ICH9, 2009)"));
        assert!(bios_looks_virtual(
            "Microsoft Corporation",
            "Virtual Machine"
        ));
        assert!(!bios_looks_virtual("LENOVO", "20XWCTO1WW"));
        assert!(!bios_looks_virtual("", ""));
    }
}
