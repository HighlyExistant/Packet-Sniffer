use std::{net::Ipv4Addr, str::FromStr};

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{self, GetKeyState};

use crate::{ip::{IPV4Header, Protocol, TcpPacket}, ip_socket::IPSocket, wsa::WSA};

mod ip;
mod ip_socket;
mod wsa;

const HOST: &'static str = "10.0.0.17";
fn main() -> Result<(), anyhow::Error> {
    let _wsa = WSA::new();
    
    let ipv4 = Ipv4Addr::from_str(HOST)?;
    let mut socket = IPSocket::new()?;
    socket.bind(
        std::net::IpAddr::V4(
            ipv4
        ), 
    )?;
    socket.include_ip_header()?;
    socket.windows_promiscuous_mode(true)?;
    
    loop {
        unsafe {
            // Not a perfect solution to get out, but I feel as though it is good enough for now
            let key_state = GetKeyState(KeyboardAndMouse::VK_ESCAPE as _);
            if key_state&0b100000000000000 != 0 {
                break;
            }
        }
        let get = socket.recvfrom(65535)?;
        let header = IPV4Header::from_unchecked(&get);
        if header.protocol() == Protocol::TCP {
            let tcp_packet = TcpPacket::as_transmuted_data(&get);
            println!("{:#?}", tcp_packet)
        }
    }
    
    socket.windows_promiscuous_mode(false)?;
    Ok(())
}