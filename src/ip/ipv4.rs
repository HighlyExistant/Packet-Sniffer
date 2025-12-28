use std::{fmt::Debug, net::Ipv4Addr, num::Wrapping, ops::Not};

use crate::ip::Protocol;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IPVersion(u8);

impl IPVersion {
    /// Automatically cuts half the byte to ensure
    /// it is using 
    pub fn from_version_hlen(value: u8) -> Self {
        Self(value>>4)
    }
}
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IPV4Header {
    version_hlen: u8,
    type_of_service: u8,
    total_length: u16,
    identification: u16,
    flags_fragment_offset: u16,
    ttl: u8,
    protocol: u8,
    checksum: u16,
    source_address: u32,
    destination_address: u32,
}
impl Debug for IPV4Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IPV4Header")
            .field("version", &self.version())
            .field("header_length", &self.header_byte_length())
            .field("total_length", &self.total_length())
            .field("identification", &self.identification())
            .field("flags", &self.flags())
            .field("fragment_offset", &self.fragment_offset())
            .field("time_to_live", &self.time_to_live())
            .field("protocol", &self.protocol())
            .field("checksum", &self.checksum())
            .field("source_address", &self.source_address())
            .field("destination_address", &self.destination_address())
            .finish()
    }
}
impl IPV4Header {
    pub fn new() -> Self {
        Self { 
            version_hlen: 0, 
            type_of_service: 0, 
            total_length: 0, 
            identification: 0, 
            flags_fragment_offset: 0, 
            ttl: 0, 
            protocol: 0, 
            checksum: 0, 
            source_address: 0, 
            destination_address: 0 
        }
    }
    /// If this is a valid IPV4 Packet, then this checksum should equal 0.
    pub fn calculate_checksum(&self) -> u16 {
        let header = self.clone();
        let sections = unsafe { std::mem::transmute_copy::<Self, [u16; 10]>(&header) };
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
    /// Corresponds to the first 4 bits in the header
    pub fn version(&self) -> IPVersion {
        IPVersion::from_version_hlen(self.version_hlen)
    }
    /// Corresponds to the HLEN field of the IPV4 Header,
    /// in bits 4..=7. The number of DWORD's in the header
    /// meaning that to get its length in bytes you must multiply
    /// this by 4.
    pub fn header_length(&self) -> u8 {
        self.version_hlen&0xf
    }
    /// A version of the HLEN field, but with its byte length
    /// already calculated and converted to usize for quick
    /// use in indexing.
    #[inline]
    pub fn header_byte_length(&self) -> usize {
        self.header_length() as usize*4
    }
    /// This field is depracated in the internet protocol
    /// and used to signal the precedence level and type
    /// of service used. It's given in the bits 8..=15.
    /// # RFC 791
    /// * Bits 0..=1 are unused
    /// * Bits 2..=4 corresponded to the type of service
    /// * Bits 5..=7 is the precedence level.
    /// # RFC 1349
    /// * Bit 0: Unused and must be zero
    /// * Bit 1: lowcost
    /// * Bit 2: reliability
    /// * Bit 3: throughput
    /// * Bit 4: lowdelay
    /// * Bit 5..=7 is the precedence level.
    pub fn type_of_service(&self) -> u8 {
        self.type_of_service
    }
    /// Gives a 16 bit total length which includes this packet
    /// header, as well as the data length. This gives it a range
    /// of possible values from 20..=65535. It's given in the bits 15..=31.
    pub fn total_length(&self) -> u16 {
        self.total_length.swap_bytes()
    }
    /// Used to identify packets when working with multiple messages.
    /// This field has gone through many changes over the years, and
    /// is sometimes implemented in different ways, maybe through a counter
    /// or a random number generator. It's given in the bits 32..=47.
    pub fn identification(&self) -> u16 {
        self.identification
    }
    pub fn flags(&self) -> u16 {
        (self.flags_fragment_offset&0b1110000000000000) >> 13
    }
    pub fn fragment_offset(&self) -> u16 {
        self.flags_fragment_offset&0b0001111111111111
    }
    pub fn time_to_live(&self) -> u8 {
        self.ttl
    }
    pub fn protocol_raw(&self) -> u8 {
        self.protocol.swap_bytes()
    }
    pub fn protocol(&self) -> Protocol {
        Protocol::from_u8(self.protocol)
    }
    pub fn checksum(&self) -> u16 {
        self.checksum
    }
    pub fn source_address_raw(&self) -> u32 {
        self.source_address
    }
    pub fn destination_address_raw(&self) -> u32 {
        self.destination_address
    }
    pub fn source_address(&self) -> std::net::IpAddr {
        std::net::IpAddr::V4(Ipv4Addr::from_bits(self.source_address.swap_bytes()))
    }
    pub fn destination_address(&self) -> std::net::IpAddr {
        std::net::IpAddr::V4(Ipv4Addr::from_bits(self.destination_address.swap_bytes()))
    }
}