//! Windows TAP-Windows6 Ethernet adapter interface. An administrator must
//! install the signed TAP driver and select an existing dedicated adapter.
//! The caller owns Windows bridge configuration; no physical NIC is modified.
use crate::frame::{Frame, Mac, MAX_FRAME};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, RawHandle}};
use std::ptr::{null, null_mut};
use std::time::Duration;

type Handle = RawHandle;
const FILE_FLAG_OVERLAPPED: u32 = 0x40000000;
const IO_PENDING: i32 = 997;
const IO_INCOMPLETE: i32 = 996;
const OPERATION_ABORTED: i32 = 995;
const WAIT_TIMEOUT: i32 = 258;
const GET_MAC: u32 = (0x22 << 16) | (1 << 2);
const SET_MEDIA_STATUS: u32 = (0x22 << 16) | (6 << 2);
#[repr(C)]
struct Overlapped {
    internal: usize, internal_high: usize, offset: u32, offset_high: u32, event: Handle,
}
#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(attr: *const c_void, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn DeviceIoControl(handle: Handle, code: u32, input: *mut c_void, input_len: u32,
        output: *mut c_void, output_len: u32, returned: *mut u32, overlapped: *mut Overlapped) -> i32;
    fn ReadFile(handle: Handle, buffer: *mut c_void, len: u32, read: *mut u32, overlapped: *mut Overlapped) -> i32;
    fn WriteFile(handle: Handle, buffer: *const c_void, len: u32, written: *mut u32, overlapped: *mut Overlapped) -> i32;
    fn GetOverlappedResultEx(handle: Handle, overlapped: *mut Overlapped, transferred: *mut u32,
        millis: u32, alertable: i32) -> i32;
    fn GetOverlappedResult(handle: Handle, overlapped: *mut Overlapped, transferred: *mut u32, wait: i32) -> i32;
    fn CancelIoEx(handle: Handle, overlapped: *mut Overlapped) -> i32;
}
struct Event(Handle);
impl Drop for Event { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
fn invalid(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, message) }

fn device_path(guid: &str) -> io::Result<String> {
    let guid = guid.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(guid);
    if guid.len()!=36 || !guid.bytes().enumerate().all(|(i,b)|
        if matches!(i,8|13|18|23) { b==b'-' } else { b.is_ascii_hexdigit() }) {
        return Err(invalid("Expected an existing TAP adapter GUID"));
    }
    Ok(format!(r"\\.\Global\{{{}}}.tap",guid))
}
pub struct Tap { file: File, mac: Mac }
impl Tap {
    pub fn open(guid: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED).open(device_path(guid)?)?;
        let mut tap = Self{file,mac:[0;6]};
        let mut mac=[0u8;6];
        let count=tap.control(GET_MAC, &mut [], &mut mac)?;
        if count!=6 || mac==[0;6] || mac[0]&1!=0 { return Err(invalid("Invalid TAP MAC address")); }
        tap.mac=mac;
        tap.media(true)?;
        Ok(tap)
    }
    pub fn mac(&self) -> Mac { self.mac }
    fn media(&mut self, connected:bool) -> io::Result<()> {
        // Driver may return the same DWORD in the output buffer.
        let mut status=(connected as u32).to_le_bytes();
        let mut output=[0u8;4];
        self.control(SET_MEDIA_STATUS,&mut status,&mut output)?;
        Ok(())
    }
    pub fn disconnect(&mut self) -> io::Result<()> { self.media(false) }
    fn control(&self, code:u32, input:&mut [u8], output:&mut [u8]) -> io::Result<usize> {
        self.operation(Duration::from_secs(2), |h,ov,n| unsafe {
            DeviceIoControl(h,code,if input.is_empty(){null_mut()}else{input.as_mut_ptr().cast()},
              input.len() as u32,if output.is_empty(){null_mut()}else{output.as_mut_ptr().cast()},
              output.len() as u32,n,ov)
        })
    }
    /// A timeout with no frame is normal. Does not configure TAP IP or routes.
    pub fn read_frame(&mut self, timeout:Duration) -> io::Result<Option<Vec<u8>>> {
        let mut bytes=vec![0u8;MAX_FRAME+1];
        match self.operation(timeout, |h,ov,n| unsafe {
            ReadFile(h,bytes.as_mut_ptr().cast(),bytes.len() as u32,n,ov)
        }) {
            Ok(size)=>{
                if size>MAX_FRAME { return Err(invalid("Oversize TAP frame")); }
                bytes.truncate(size);
                Frame::parse(&bytes).map_err(|_|invalid("Invalid TAP Ethernet frame"))?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind()==io::ErrorKind::TimedOut => Ok(None),
            Err(e)=>Err(e),
        }
    }
    pub fn write_frame(&mut self, bytes:&[u8], timeout:Duration) -> io::Result<()> {
        Frame::parse(bytes).map_err(|_|invalid("Invalid Ethernet frame"))?;
        let written=self.operation(timeout, |h,ov,n| unsafe {
            WriteFile(h,bytes.as_ptr().cast(),bytes.len() as u32,n,ov)
        })?;
        if written!=bytes.len() { return Err(io::Error::new(io::ErrorKind::WriteZero,"Partial TAP frame")); }
        Ok(())
    }
    fn operation(&self, timeout:Duration, start:impl FnOnce(Handle,*mut Overlapped,*mut u32)->i32)
        -> io::Result<usize> {
        let handle=self.file.as_raw_handle();
        let event=Event(unsafe { CreateEventW(null(),1,0,null()) });
        if event.0.is_null() { return Err(io::Error::last_os_error()); }
        let mut ov=Overlapped{internal:0,internal_high:0,offset:0,offset_high:0,event:event.0};
        let mut transferred=0;
        if start(handle,&mut ov,&mut transferred)!=0 { return Ok(transferred as usize); }
        let error=io::Error::last_os_error();
        if error.raw_os_error()!=Some(IO_PENDING) { return Err(error); }
        let millis=timeout.as_millis().min(u32::MAX as u128-1) as u32;
        // SAFETY: The buffer, OVERLAPPED and event remain alive until completion.
        // On any wait error we cancel and drain, including a completion race.
        // A malfunctioning kernel driver may take longer than the requested timeout.
        if unsafe { GetOverlappedResultEx(handle,&mut ov,&mut transferred,millis,0) }!=0 {
            return Ok(transferred as usize);
        }
        let wait_error=io::Error::last_os_error();
        unsafe { CancelIoEx(handle,&mut ov); }
        if unsafe { GetOverlappedResult(handle,&mut ov,&mut transferred,1) }!=0 {
            return Ok(transferred as usize);
        }
        let completion_error=io::Error::last_os_error();
        // GetOverlappedResultEx with a zero timeout reports
        // ERROR_IO_INCOMPLETE for an unsignalled operation. The room polls
        // with Duration::ZERO, so an idle TAP is NOT a disconnected TAP.
        // Only report a benign timeout when cancellation actually completed;
        // a real driver/device fault must remain visible to the caller.
        if matches!(wait_error.raw_os_error(),Some(WAIT_TIMEOUT|IO_INCOMPLETE))
            && completion_error.raw_os_error()==Some(OPERATION_ABORTED) {
            Err(io::Error::new(io::ErrorKind::TimedOut,"TAP I/O timed out"))
        }else{Err(completion_error)}
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_device_path() {
        assert_eq!(device_path("01234567-89ab-cdef-0123-456789abcdef").unwrap(),
            r"\\.\Global\{01234567-89ab-cdef-0123-456789abcdef}.tap");
        assert!(device_path(r"..\COM1").is_err());
    }
    #[test]
    #[ignore = "Requires a dedicated installed TAP-Windows6 adapter"]
    fn native_open_disconnect() {
        let guid=std::env::var("MESHLINK_TAP_TEST_GUID").expect("select a dedicated test adapter");
        let mut tap=Tap::open(&guid).unwrap();
        assert_ne!(tap.mac(),[0;6]);
        // Production room workers use zero-timeout polling. An idle driver
        // returns ERROR_IO_INCOMPLETE (996) before cancellation completes.
        // Exercise both the native immediate-completion and idle code paths.
        let mut idle=false;
        for _ in 0..128{idle|=tap.read_frame(Duration::ZERO).expect("zero-timeout TAP polling must not abort an idle room").is_none();}
        assert!(idle,"isolated TAP did not exercise idle nonblocking read");
        tap.disconnect().unwrap();
    }
}
