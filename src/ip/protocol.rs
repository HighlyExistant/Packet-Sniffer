
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// 0x00, IPV6 Hop-by-Hop Option
    HOPOPT,
    /// 0x01, Internet Control Message Protocol
    ICMP, 
    /// 0x02 Internet Group Management Protocol
    IGMP,
    /// 0x03, Gateway-to-Gateway Protocol
    GGP,
    /// 0x04, IP in IP encapsulation
    IPinIP,
    /// 0x05, Internet Stream Protocol
    ST,
    /// 0x06, Transmission Control Protocol
    TCP,
    /// 0x07, Core-based trees
    CBT,
    /// 0x08, Exterior Gateway Protocol
    EGP,
    /// 0x09, Interior gateway protocol
    IGP,
    /// 0x0A, BBN RCC Monitoring
    BBNRCCMON,
    /// 0x0B, Network Voice Protocol
    NVPII,
    /// 0x0C, Xerox PUP
    PUP,
    /// 0x0D, ARGUS
    ARGUS,
    /// 0x0E, EMCON
    EMCON,
    /// 0x0F, Cross Net Debugger
    XNET,
    /// 0x10, Chaos
    CHAOS,
    /// 0x11, User Datagram Protocol
    UDP,
    /// Values ranging from 0x94 to 0xFC
    Unassigned,
    /// 0xFD and 0xFE for use in experimentation and testing
    Experimental,
    /// 0xFF
    Reserved
}
impl Protocol {
    pub fn from_u8(value: u8) -> Self {
        match value {
            0x00 => Self::HOPOPT,
            0x01 => Self::ICMP,
            0x02 => Self::IGMP,
            0x03 => Self::GGP,
            0x04 => Self::IPinIP,
            0x05 => Self::ST,
            0x06 => Self::TCP,
            0x07 => Self::CBT,
            0x08 => Self::EGP,
            0x09 => Self::IGP,
            0x0A => Self::BBNRCCMON,
            0x0B => Self::NVPII,
            0x0C => Self::PUP,
            0x0D => Self::ARGUS,
            0x0E => Self::EMCON,
            0x0F => Self::XNET,
            0x10 => Self::CHAOS,
            0x11 => Self::UDP,
            0xFD | 0xFE => Self::Experimental,
            0xFF => Self::Reserved,
            _ => Self::Unassigned
        }
    }
}