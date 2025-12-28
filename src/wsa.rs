use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};
#[derive(Clone, Default)]
pub struct WSA {
    _data: WSADATA,
}

impl WSA {
    pub fn new() -> Self {
        unsafe {
            let mut _data = WSADATA::default();
            WSAStartup(2 | (2<<8), &mut _data);
            Self { _data }
        }
    }
}

impl Drop for WSA {
    fn drop(&mut self) {
        unsafe { WSACleanup(); }
    }
}