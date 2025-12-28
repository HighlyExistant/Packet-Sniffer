use std::net::IpAddr;

use windows_sys::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IP_HDRINCL, IPPROTO_IP, RCVALL_OFF, RCVALL_ON, SIO_RCVALL, SOCK_RAW, SOCKADDR, SOCKADDR_IN, SOCKET_ERROR, WSAIoctl, bind, closesocket, recvfrom, setsockopt, socket};

pub struct IPSocket {
    socket: usize,
}

impl IPSocket {
    pub fn new() -> Result<Self, std::io::Error> {
        unsafe {
            let socket = socket(
                AF_INET as i32, 
                SOCK_RAW, 
                IPPROTO_IP
            );
            if socket == INVALID_SOCKET {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self { socket })
        }
    }
    fn sock_result(result: i32) -> Result<(), std::io::Error> {
        if result == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    fn addr_to_sockaddr_in(addr: IpAddr) -> SOCKADDR_IN {
        match addr {
            IpAddr::V4(v4) => {
                println!("{:x}", v4.to_bits().swap_bytes());
                SOCKADDR_IN { 
                    sin_family: AF_INET,
                    sin_addr: IN_ADDR { 
                        S_un: IN_ADDR_0 { 
                            S_addr: v4.to_bits().swap_bytes(),
                        } 
                    },
                    sin_port: 0,
                    ..Default::default()
                }
            }
            IpAddr::V6(_) => {
                unimplemented!()
            }
        }
    }
    pub fn bind(&mut self, addr: IpAddr) -> Result<(), std::io::Error> {
        unsafe {
            let addr = Self::addr_to_sockaddr_in(addr);
            let result = bind(self.socket, &raw const addr as _, std::mem::size_of::<SOCKADDR_IN>() as _);
            Self::sock_result(result)
        }
    }
    /// For this function to work, one needs administrative permissions
    pub fn include_ip_header(&mut self) -> Result<(), std::io::Error> {
        let dword_bool = 1u32;
        unsafe {
            let result = setsockopt(
                self.socket, 
                IPPROTO_IP, 
                IP_HDRINCL, 
                &raw const dword_bool as _, 
                4
            );
            Self::sock_result(result)
        }
    }
    pub fn windows_promiscuous_mode(&mut self, enter: bool) -> Result<(), std::io::Error> {
        unsafe {
            let mut bytesreturned = 0;
            let in_buffer = if enter {
                RCVALL_ON
            } else {
                RCVALL_OFF
            };
            let result = WSAIoctl(
                self.socket as _, 
                SIO_RCVALL, 
                &raw const in_buffer as _, 
                std::mem::size_of::<i32>() as _, 
                std::ptr::null_mut(), 
                0, 
                &mut bytesreturned, 
                std::ptr::null_mut(), 
                None
            );
            Self::sock_result(result)
        }
    }
    pub fn recvfrom(&mut self, size: usize) -> Result<Vec<u8>, std::io::Error> {
        let mut sockaddr = SOCKADDR::default();
        let mut fromlen = std::mem::size_of::<SOCKADDR>();
        let mut ret = vec![0u8; size];
        unsafe {
            let result = recvfrom(
                self.socket, 
                ret.as_mut_ptr(), 
                size as _, 
                0, 
                &mut sockaddr, 
                &raw mut fromlen as _,
            );
            Self::sock_result(result)?;
        }
        Ok(ret)
    }
}

impl Drop for IPSocket {
    fn drop(&mut self) {
        unsafe {
            closesocket(self.socket);
        }
    }
}