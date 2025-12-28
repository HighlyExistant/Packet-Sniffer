use std::{ffi::CString, fmt::Debug, pin::Pin, ptr::NonNull};

use crate::ip::{IPV4Header, calculate_checksum};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    acknowledgement_number: u32,
    data_offset: u8,
    flags: u8,
    window_size: u16,
    checksum: u16,
    urgent_pointer: u16,
}

impl TcpHeader {
    pub fn new() -> Self {
        Self { 
            source_port: 0, 
            destination_port: 0, 
            sequence_number: 0, 
            acknowledgement_number: 0, 
            data_offset: 0, 
            flags: 0,
            window_size: 0, 
            checksum: 0, 
            urgent_pointer: 0, 
        }
    }
    /// Fails if the slice is not larger than or equal to 
    /// 20 bytes in length.
    pub fn from_unchecked(slice: &[u8]) -> Self {
        assert!(slice.len() >= 20, "Minimum packet length is 20 bytes");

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
    /// Typically chosen by the computer at random
    pub fn source_port(&self) -> u16 {
        self.source_port.swap_bytes()
    }
    pub fn destination_port(&self) -> u16 {
        self.destination_port.swap_bytes()
    }
    pub fn sequence_number(&self) -> u32 {
        self.sequence_number
    }
    pub fn acknowledgement_number(&self) -> u32 {
        self.acknowledgement_number
    }
    /// The number of DWORD's in the header meaning that to 
    /// get its length in bytes you must multiply this by 4.
    pub fn data_offset(&self) -> u8 {
        ((self.data_offset&0xff)>>4) as u8
    }
    /// A version of the data_offset field, but with its byte length
    /// already calculated and converted to usize for quick
    /// use in indexing. It's also been renamed to header_byte_length.
    pub fn header_byte_length(&self) -> usize {
        self.data_offset() as usize *4
    }
    pub fn flags(&self) -> u8 {
        self.flags
    }
    /// urgent pointer flag
    pub fn urg_flag_set(&self) -> bool {
        self.flags()&0b000000001 != 0
    }
    /// Acknowledgement flag
    pub fn ack_flag_set(&self) -> bool {
        self.flags()&0b000000010 != 0
    }
    /// Push function flag
    pub fn psh_flag_set(&self) -> bool {
        self.flags()&0b000000100 != 0
    }
    /// Reset connection flag
    pub fn rst_flag_set(&self) -> bool {
        self.flags()&0b000001000 != 0
    }
    /// Used for the three way handshake of TCP
    pub fn syn_flag_set(&self) -> bool {
        self.flags()&0b000001000 != 0
    }
    /// Finish flag
    pub fn fin_flag_set(&self) -> bool {
        self.flags()&0b000001000 != 0
    }
    pub fn window_size(&self) -> u16 {
        self.window_size.swap_bytes()
    }
    pub fn checksum(&self) -> u16 {
        self.checksum
    }
    pub fn calculate_checksum(&self) -> u16 {
        calculate_checksum(self)
    }
    pub fn urgent_pointer(&self) -> u16 {
        self.urgent_pointer
    }
}

impl Debug for TcpHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpHeader")
            .field("source_port", &self.source_port())
            .field("destination_port", &self.destination_port())
            .field("sequence_number", &self.sequence_number())
            .field("acknowledgement_number", &self.acknowledgement_number())
            .field("data_offset", &self.data_offset())
            .field("flags", &self.flags())
            .field("window_size", &self.window_size())
            .field("checksum", &self.checksum())
            .field("urgent_pointer", &self.urgent_pointer())
            .finish()
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TcpPseudoHeader {
    source_ip: u32,
    destination_ip: u32,
    reserved: u8,
    protocol: u8,
    tcp_length: u16
}

impl TcpPseudoHeader {
    pub fn new() -> Self {
        Self { 
            source_ip: 0, 
            destination_ip: 0, 
            reserved: 0, 
            protocol: 0, 
            tcp_length: 0 
        }
    }
    /// Fails if the slice is not larger than or equal to 
    /// 12 bytes in length.
    pub fn from_unchecked(slice: &[u8]) -> Self {
        assert!(slice.len() >= 12, "Minimum packet length is 12 bytes");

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
    pub fn source_ip(&self) -> u32 {
        self.source_ip.swap_bytes()
    }
    pub fn destination_ip(&self) -> u32 {
        self.destination_ip.swap_bytes()
    }
    pub fn protocol(&self) -> u8 {
        self.protocol&0b00111111
    }
    pub fn tcp_length(&self) -> u16 {
        self.tcp_length.swap_bytes()
    }
}

impl Debug for TcpPseudoHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpPseudoHeader")
            .field("source_ip", &self.source_ip())
            .field("destination_ip", &self.destination_ip())
            .field("protocol", &self.protocol())
            .field("tcp_length", &self.tcp_length())
            .finish()
    }
}
pub struct TcpPacket<'a> {
    /// Contains the IP Packet
    ip_header: IPV4Header,
    /// Contains the TCPHeader in the IP Format
    tcp_header: TcpHeader,
    /// Contains the packet information of the TCP call
    pub packet: &'a [u8],
}

impl<'a> Debug for TcpPacket<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let string = self.packet.into_iter().map(|c|c.clone() as char).collect::<String>();

        f.debug_struct("TcpPacket")
            .field("ip_header", &self.ip_header)
            .field("tcp_header", &self.tcp_header)
            .field("data", &string)
            .finish()
    }
}

impl<'a> TcpPacket<'a> {
    pub fn as_transmuted_data(slice: &'a [u8]) -> Self {
        let ip_header = IPV4Header::from_unchecked(&slice);
        let hlen = ip_header.header_byte_length() as usize;
        let total_length = ip_header.total_length() as usize;
        let value = &slice[hlen..(total_length)];
        
        let tcp_header = TcpHeader::from_unchecked(value);
        
        let tcp_packet_start = hlen+tcp_header.header_byte_length();
        let tcp_packet_size = total_length-tcp_packet_start;
        let data = &slice[tcp_packet_start..(tcp_packet_start+tcp_packet_size)];
        Self { 
            ip_header, 
            tcp_header, 
            packet: data,
        }
    }
}