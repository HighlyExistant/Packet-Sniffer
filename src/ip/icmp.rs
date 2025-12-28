use std::ops::Not;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ICMPHeader {
    r#type: u8,
    code: u8,
    checksum: u16,
    content: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoReplyCode {
    EchoReply
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationUnreachableCode {
    NetworkUnreachable,
    HostUnreachable,
    ProtocolUnreachable,
    PortUnreachable,
    /// The DF Flag in the IP Header is set
    FragmentationRequired,
    SourceRouteFailed,
    UnknownNetwork,
    UnknownHost,
    SourceHostIsolated,
    NetworkAdministrativelyProhibited,
    HostAdministrativelyProhibited,
    NetworkUnreachableForToS,
    HostUnreachableForToS,
    CommunicationAdministrativelyProhibited,
    HostPrecedenceViolation,
    PrecedenceCutoffInEffect,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectMessageCode {
    ForNetwork,
    ForHost,
    ForToSAndNetwork,
    ForToSAndHost,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeExceededCode {
    TTLExpireInTransit,
    FragmentReassemblyTimeExceeded,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterProblemCode {
    PointerIndicatesTheError,
    MissingARequiredOption,
    BadLength,
    Unknown
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMessage {
    EchoReply {
        code: EchoReplyCode,
        /// Used to match echos and replies
        identifier: u16,
        sequence_number: u16,
    },
    Reserved,
    DestinationUnreachable(DestinationUnreachableCode),
    SourceQuench,
    RedirectMessage(RedirectMessageCode),
    Depracated,
    EchoRequest,
    RouterAdvertisement,
    RouterSolicitation,
    TimeExceeded(TimeExceededCode),
    /// Problem with the IP Header
    ParameterProblem(ParameterProblemCode),
}
impl ICMPHeader {
    pub fn new() -> Self {
        Self { 
            r#type: 0, 
            code: 0, 
            checksum: 0, 
            content: 0 
        }
    }
    /// If this is a valid IPV4 Packet, then this checksum should equal 0.
    pub fn calculate_checksum(&self) -> u16 {
        let header = self.clone();
        let sections = unsafe { std::mem::transmute_copy::<Self, [u16; 4]>(&header) };
        let sum = sections.iter().fold(0u16, |a, b|{
            if let Some(not_carried) = a.checked_add(*b) {
                not_carried
            } else {
                a.wrapping_add(*b) + 1
            }
        });
        sum.not()
    }
    /// Fails if the slice is not larger than or equal to 
    /// 8 bytes in length.
    pub fn from_unchecked(slice: &[u8]) -> Self {
        assert!(slice.len() >= 8, "Minimum packet length is 20 bytes");

        let mut this = Self::new();
        unsafe { 
            std::ptr::copy_nonoverlapping(
                slice.as_ptr(), 
                &raw mut this as _, 
                std::mem::size_of::<Self>(),
            ) 
        };
        this
    }
    pub fn control_message_type(&self) -> ControlMessage {
        match self.r#type {
            0 => {
                ControlMessage::EchoReply { 
                    code: EchoReplyCode::EchoReply, 
                    identifier: (self.content>>16) as u16, 
                    sequence_number: (self.content&0xffff) as u16,
                }
            }
            1 | 2 => {
                ControlMessage::Reserved
            }
            3 => {
                let code = match self.code {
                    0 => DestinationUnreachableCode::NetworkUnreachable,
                    1 => DestinationUnreachableCode::HostUnreachable,
                    2 => DestinationUnreachableCode::ProtocolUnreachable,
                    3 => DestinationUnreachableCode::PortUnreachable,
                    4 => DestinationUnreachableCode::FragmentationRequired,
                    5 => DestinationUnreachableCode::SourceRouteFailed,
                    6 => DestinationUnreachableCode::UnknownNetwork,
                    7 => DestinationUnreachableCode::UnknownHost,
                    8 => DestinationUnreachableCode::SourceHostIsolated,
                    9 => DestinationUnreachableCode::NetworkAdministrativelyProhibited,
                    10 => DestinationUnreachableCode::HostAdministrativelyProhibited,
                    11 => DestinationUnreachableCode::NetworkUnreachableForToS,
                    12 => DestinationUnreachableCode::HostUnreachableForToS,
                    13 => DestinationUnreachableCode::CommunicationAdministrativelyProhibited,
                    14 => DestinationUnreachableCode::HostPrecedenceViolation,
                    15 => DestinationUnreachableCode::PrecedenceCutoffInEffect,
                    _ => DestinationUnreachableCode::Unknown,
                };
                ControlMessage::DestinationUnreachable(code)
            }
            4 => ControlMessage::SourceQuench,
            5 => {
                let code = match self.code {
                    0 => RedirectMessageCode::ForNetwork,
                    1 => RedirectMessageCode::ForHost,
                    2 => RedirectMessageCode::ForToSAndHost,
                    3 => RedirectMessageCode::ForToSAndHost,
                    _ => RedirectMessageCode::Unknown,
                };
                ControlMessage::RedirectMessage(code)
            }
            6 | 7 => ControlMessage::Depracated,
            8 => ControlMessage::EchoRequest,
            9 => ControlMessage::RouterAdvertisement,
            10 => ControlMessage::RouterSolicitation,
            11 => {
                let code = match self.code {
                    0 => TimeExceededCode::TTLExpireInTransit,
                    1 => TimeExceededCode::FragmentReassemblyTimeExceeded,
                    _ => TimeExceededCode::Unknown,
                };
                ControlMessage::TimeExceeded(code)
            }
            12 => {
                let code = match self.code {
                    0 => ParameterProblemCode::PointerIndicatesTheError,
                    1 => ParameterProblemCode::MissingARequiredOption,
                    2 => ParameterProblemCode::BadLength,
                    _ => ParameterProblemCode::Unknown,
                };
                ControlMessage::ParameterProblem(code)
            }
            _ => { // There are more but im lazy
                println!("{}", self.r#type);
                ControlMessage::Depracated
            }
        }
    }
}