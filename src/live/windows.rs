//! Windows: the packet monitor that is part of the system shows the packets, no driver has to be installed.

use readable_later::{capture::Packet, Watch};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows_sys::core::{s, w, HRESULT, PCSTR};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
    SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};

type Handle = *mut c_void;

/// One packet, as the packet monitor describes it.
#[repr(C)]
struct Descriptor {
    data: *const u8,
    size: u32,
    about: u32,
    packet: u32,
    length: u32,
    missed: [u32; 2],
}

#[repr(C)]
struct Stream {
    context: *mut c_void,
    events: Option<extern "system" fn(*mut c_void, *const c_void, u32)>,
    data: extern "system" fn(*mut c_void, *const Descriptor),
    /// Room for bursts, in steps of 256 KB.
    room: u16,
    cut: u16,
}

pub fn allowed() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Starts the program once more, and Windows asks whether it may be administrator.
pub fn ask(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("Only the administrator may see the traffic of all programs. Start it in a terminal that runs as administrator.".into());
    }
    let program = wide(std::env::current_exe().map_err(|e| e.to_string())?);
    let done = unsafe { ShellExecuteW(std::ptr::null_mut(), w!("runas"), program.as_ptr(), std::ptr::null(), std::ptr::null(), 1) };
    if done as usize > 32 { Ok(()) } else { Err("Only the administrator may see the traffic of all programs.".into()) }
}

/// Opens the browser. The desktop does it, because a browser should not run as administrator.
pub fn open(address: &str) {
    let _ = std::process::Command::new("explorer.exe").arg(address).spawn();
}

extern "system" fn arrived(context: *mut c_void, d: *const Descriptor) {
    let (watch, d) = unsafe { (&*(context as *const Mutex<Watch>), &*d) };
    let word = |at: u32| unsafe { d.data.add((d.about + at) as usize).cast::<u16>().read_unaligned() };
    // what the packet starts with: 1 is Ethernet, 3 is IP
    let link = match word(14) {
        1 => 1,
        3 => 101,
        _ => return,
    };
    if std::env::var_os("READABLE_LATER_DEBUG").is_some() {
        eprintln!("group {} n {} dir {} kind {} part {} edge {} length {}", word(0), word(10), word(12), word(14), word(16), word(18), d.length);
    }
    let packet = unsafe { std::slice::from_raw_parts(d.data.add(d.packet as usize), d.length as usize) };
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |t| t.as_secs_f64());
    if let Ok(mut watch) = watch.lock() {
        watch.packet(Packet { time, link, data: packet, program: None });
    }
}

pub fn start(watch: Arc<Mutex<Watch>>, _: Option<String>) -> Result<String, String> {
    let mut programs = Programs::default();
    watch.lock().unwrap().lookup = Some(Box::new(move |udp, address, port| programs.find(udp, address, port)));
    unsafe {
        let library = LoadLibraryExW(w!("PktMonApi.dll"), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        let old = "Watching needs Windows 11 or Windows Server 2022. Recordings can be judged on older systems too.";
        if library.is_null() {
            return Err(old.into());
        }
        let get = |name: PCSTR| GetProcAddress(library, name).ok_or(old);
        macro_rules! function {
            ($name:literal, $($kind:ty),*) => { std::mem::transmute::<unsafe extern "system" fn() -> isize, extern "system" fn($($kind),*) -> HRESULT>(get(s!($name))?) };
        }
        let check = |step: &str, code: HRESULT| if code < 0 { Err(format!("The packet monitor of Windows refused to {step} (0x{code:08x}).")) } else { Ok(()) };
        let initialize = function!("PacketMonitorInitialize", u32, *mut c_void, *mut Handle);
        let session = function!("PacketMonitorCreateLiveSession", Handle, *const u16, *mut Handle);
        let sources = function!("PacketMonitorEnumDataSources", Handle, u32, u8, usize, *mut usize, *mut u64);
        let add = function!("PacketMonitorAddSingleDataSourceToSession", Handle, *const c_void);
        let stream = function!("PacketMonitorCreateRealtimeStream", Handle, *const Stream, *mut Handle);
        let attach = function!("PacketMonitorAttachOutputToSession", Handle, Handle);
        let activate = function!("PacketMonitorSetSessionActive", Handle, u8);

        let (mut monitor, mut live, mut output): (Handle, Handle, Handle) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        check("start", initialize(0x0001_0000, std::ptr::null_mut(), &mut monitor))?;
        check("open a session", session(monitor, w!("readable-later"), &mut live))?;
        // only the network cards, otherwise every packet shows up at each step through Windows
        let mut size = 0;
        sources(monitor, 1, 0, 0, &mut size, std::ptr::null_mut());
        let mut list = vec![0u64; size / 8 + 512];
        check("list the network cards", sources(monitor, 1, 0, list.len() * 8, &mut size, list.as_mut_ptr()))?;
        let count = *list.as_ptr().cast::<u32>() as usize;
        for card in list.iter().skip(1).take(count) {
            check("watch a network card", add(live, *card as *const c_void))?;
        }
        // the watch lives as long as the program
        let context = Arc::into_raw(watch) as *mut c_void;
        let settings = Stream { context, events: None, data: arrived, room: 10, cut: 9000 };
        check("stream", stream(monitor, &settings, &mut output))?;
        check("stream", attach(live, output))?;
        check("begin", activate(live, 1))?;
        Ok(format!("{count} network card{}", if count == 1 { "" } else { "s" }))
    }
}

/// Which program has which port open.
#[derive(Default)]
pub struct Programs {
    ports: HashMap<(bool, u16), Vec<(IpAddr, u32)>>,
    names: HashMap<u32, String>,
    read: Option<Instant>,
    /// When the lists may be read again.
    next: Option<Instant>,
}

impl Programs {
    pub fn find(&mut self, udp: bool, address: IpAddr, port: u16) -> Option<String> {
        if port == 0 {
            return None;
        }
        // a port can belong to somebody else after a while
        let old = self.read.is_none_or(|t| t.elapsed().as_millis() > 500);
        let known = self.known(udp, address, port).filter(|_| !old).or_else(|| {
            let now = Instant::now();
            if self.next.is_some_and(|t| now < t) {
                return None;
            }
            self.refresh();
            self.read = Some(now);
            self.next = Some(Instant::now() + 2 * now.elapsed());
            self.known(udp, address, port)
        })?;
        if known == 0 {
            return None;
        }
        Some(self.names.entry(known).or_insert_with(|| name(known)).clone())
    }

    fn known(&self, udp: bool, address: IpAddr, port: u16) -> Option<u32> {
        let list = self.ports.get(&(udp, port))?;
        list.iter().find(|s| s.0 == address).or_else(|| list.iter().find(|s| s.0.is_unspecified())).map(|s| s.1)
    }

    fn refresh(&mut self) {
        self.ports.clear();
        self.names.clear();
        // for each table: the size of a row and where address, port and process are in it
        for (udp, six, row, address, port, process) in
            [(false, false, 24, 4, 8, 20), (false, true, 56, 0, 20, 52), (true, false, 12, 0, 4, 8), (true, true, 28, 0, 20, 24)]
        {
            let family = if six { AF_INET6 } else { AF_INET } as u32;
            let mut size = 0u32;
            let mut table: Vec<u8> = Vec::new();
            for _ in 0..4 {
                let at = if table.is_empty() { std::ptr::null_mut() } else { table.as_mut_ptr().cast() };
                let code = unsafe {
                    if udp {
                        GetExtendedUdpTable(at, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
                    } else {
                        GetExtendedTcpTable(at, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
                    }
                };
                if code == 0 && !table.is_empty() {
                    break;
                }
                table = vec![0; size as usize + 4096];
                size = table.len() as u32;
            }
            let count = table.get(..4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap())) as usize;
            for r in table.get(4..).unwrap_or(&[]).chunks_exact(row).take(count) {
                let place: IpAddr = if six {
                    Ipv6Addr::from(<[u8; 16]>::try_from(&r[address..address + 16]).unwrap()).into()
                } else {
                    Ipv4Addr::from(<[u8; 4]>::try_from(&r[address..address + 4]).unwrap()).into()
                };
                let number = u32::from_le_bytes(r[process..process + 4].try_into().unwrap());
                self.ports.entry((udp, u16::from_be_bytes([r[port], r[port + 1]]))).or_default().push((place, number));
            }
        }
    }
}

/// The name of the service in a process, if there is only one.
fn service(process: u32) -> Option<String> {
    let mut list = vec![0u64; 1 << 16];
    let (mut missing, mut count, mut next) = (0, 0, 0);
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        let room = (list.len() * 8) as u32;
        let (all, running) = (SERVICE_WIN32, SERVICE_ACTIVE);
        let done = EnumServicesStatusExW(manager, 0, all, running, list.as_mut_ptr().cast(), room, &mut missing, &mut count, &mut next, std::ptr::null());
        CloseServiceHandle(manager);
        if done == 0 {
            return None;
        }
        let services = std::slice::from_raw_parts(list.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize);
        let mut here = services.iter().filter(|s| s.ServiceStatusProcess.dwProcessId == process);
        let (Some(one), None) = (here.next(), here.next()) else { return None };
        let length = (0..).take_while(|&i| *one.lpDisplayName.add(i) != 0).count();
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(one.lpDisplayName, length)))
    }
}

/// The file name of a program.
fn name(process: u32) -> String {
    let mut path = [0u16; 1024];
    let mut length = path.len() as u32;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process);
        if !handle.is_null() {
            QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length);
            CloseHandle(handle);
        } else {
            length = 0;
        }
    }
    let path = String::from_utf16_lossy(&path[..length as usize]);
    match path.rsplit('\\').next() {
        Some("") | None => "Windows".into(),
        // the host of the services of Windows
        Some(file) if file.eq_ignore_ascii_case("svchost.exe") => service(process).unwrap_or(file.into()),
        Some(file) => file.into(),
    }
}
