mod ipv4;
mod protocol;
mod icmp;
mod tcp;
use std::ops::Not;

pub use ipv4::*;
pub use protocol::*;
pub use icmp::*;
pub use tcp::*;

pub fn calculate_checksum<T: Clone>(value: &T) -> u16 {
    let header = value.clone();
    let sections: &[u16] = unsafe { std::slice::from_raw_parts(&raw const value as _, std::mem::size_of::<T>()/2) };
    let sum = sections.iter().fold(0u16, |a, b|{
        if let Some(not_carried) = a.checked_add(*b) {
            not_carried
        } else {
            a.wrapping_add(*b) + 1
        }
    });
    sum.not()
}