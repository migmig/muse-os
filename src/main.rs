//! MuseOS 0.28.0 — a real kernel in Rust, booted via UEFI.
//!
//! Boot flow:
//!   1. UEFI firmware loads BOOTX64.EFI and calls `efi_main`.
//!   2. Loader phase: initialise COM1 serial, locate GOP and set a
//!      graphics mode, find the ACPI RSDP, fetch the UEFI memory map.
//!   3. `ExitBootServices` — firmware boot services are gone for good.
//!   4. Kernel phase (see kernel.rs): own GDT/TSS, IDT with exception +
//!      IRQ handlers, ACPI MADT -> Local APIC timer + IOAPIC routing
//!      (PIC+PIT fallback), SMP scheduler over all online CPUs,
//!      PS/2 keyboard/mouse IRQs, physical frame allocator, heap
//!      allocator for `alloc`, own page tables (W^X, NX, null page
//!      unmapped).
//!   5. Graphical shell rendered into the GOP framebuffer, input from
//!      PS/2 interrupts only (no firmware console anywhere).
//!
//! No external crates. The kernel installs its own page tables
//! with W^X and, since 0.18.0, relocates itself to a higher-half
//! image alias with a direct map of physical memory (see the
//! paging section of kernel.rs).

#![no_std]
#![no_main]

extern crate alloc;

mod elf;
mod font;
mod kernel;
mod net;
mod storage;
mod usb;

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;

// ---------------------------------------------------------------------------
// Minimal UEFI definitions (loader phase only)
// ---------------------------------------------------------------------------

type EfiStatus = usize;
const EFI_SUCCESS: EfiStatus = 0;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct EfiGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const GOP_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_a9de, data2: 0x23dc, data3: 0x4a38,
    data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};
/// ACPI 2.0+ RSDP GUID
const ACPI20_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_e871, data2: 0xe4f1, data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};
/// ACPI 1.0 RSDP GUID
const ACPI10_GUID: EfiGuid = EfiGuid {
    data1: 0xeb9d_2d30, data2: 0x2d88, data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

/// EFI_BOOT_SERVICES (spec order; only fields we call are typed)
#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    raise_tpl: *const c_void,
    restore_tpl: *const c_void,
    allocate_pages: *const c_void,
    free_pages: *const c_void,
    get_memory_map: extern "efiapi" fn(
        *mut usize, *mut u8, *mut usize, *mut usize, *mut u32,
    ) -> EfiStatus,
    allocate_pool: *const c_void,
    free_pool: extern "efiapi" fn(*mut c_void) -> EfiStatus,
    create_event: *const c_void,
    set_timer: *const c_void,
    wait_for_event: *const c_void,
    signal_event: *const c_void,
    close_event: *const c_void,
    check_event: *const c_void,
    install_protocol_interface: *const c_void,
    reinstall_protocol_interface: *const c_void,
    uninstall_protocol_interface: *const c_void,
    handle_protocol: *const c_void,
    reserved: *const c_void,
    register_protocol_notify: *const c_void,
    locate_handle: *const c_void,
    locate_device_path: *const c_void,
    install_configuration_table: *const c_void,
    load_image: *const c_void,
    start_image: *const c_void,
    exit: *const c_void,
    unload_image: *const c_void,
    exit_boot_services: extern "efiapi" fn(*mut c_void, usize) -> EfiStatus,
    get_next_monotonic_count: *const c_void,
    stall: *const c_void,
    set_watchdog_timer: extern "efiapi" fn(usize, u64, usize, *const u16) -> EfiStatus,
    connect_controller: *const c_void,
    disconnect_controller: *const c_void,
    open_protocol: *const c_void,
    close_protocol: *const c_void,
    open_protocol_information: *const c_void,
    protocols_per_handle: *const c_void,
    locate_handle_buffer: *const c_void,
    locate_protocol:
        extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> EfiStatus,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *mut GopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

#[repr(C)]
struct GraphicsOutput {
    query_mode:
        extern "efiapi" fn(*mut GraphicsOutput, u32, *mut usize, *mut *mut GopModeInfo) -> EfiStatus,
    set_mode: extern "efiapi" fn(*mut GraphicsOutput, u32) -> EfiStatus,
    blt: *const c_void,
    mode: *mut GopMode,
}

#[repr(C)]
struct ConfigTable {
    guid: EfiGuid,
    table: *mut c_void,
}

/// EFI_SYSTEM_TABLE (only fields used in the loader phase are typed)
#[repr(C)]
pub struct SystemTable {
    hdr: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    _pad: u32,
    console_in_handle: *mut c_void,
    con_in: *mut c_void,
    console_out_handle: *mut c_void,
    con_out: *mut c_void,
    standard_error_handle: *mut c_void,
    std_err: *mut c_void,
    runtime_services: *mut c_void,
    boot_services: *mut BootServices,
    number_of_table_entries: usize,
    configuration_table: *mut ConfigTable,
}

// ---------------------------------------------------------------------------
// Colours (packed 0xRRGGBB) and the framebuffer drawing layer
// ---------------------------------------------------------------------------

const COL_WHITE: u32 = 0xF2F5F9;
const COL_CYAN: u32 = 0x4DD0E1;
const COL_GREEN: u32 = 0x69F0AE;
const COL_YELLOW: u32 = 0xFFD54F;
const COL_TERM_BG: u32 = 0x10131A;
const COL_WINDOW_BG: u32 = 0x1B2130;

#[derive(Clone, Copy)]
struct Screen {
    fb: *mut u32,
    width: u32,
    height: u32,
    stride: u32, // pixels per scan line (may exceed width)
    pixel_format: u32,
    masks: [u32; 4],
    scale: u32, // font scale factor
    // Window / terminal geometry, computed at init.
    win_x: u32,
    win_y: u32,
    win_w: u32,
    win_h: u32,
    term_w: u32,
    term_h: u32,
    cols: u32,
    rows: u32,
    fb_size: usize,
    mode_number: u32,
    max_mode: u32,
}

impl Screen {
    fn char_w(&self) -> u32 {
        6 * self.scale
    }
    fn char_h(&self) -> u32 {
        9 * self.scale
    }

    /// Pack an 0xRRGGBB colour into the framebuffer's pixel format.
    fn encode(&self, rgb: u32) -> u32 {
        let r = (rgb >> 16) & 0xFF;
        let g = (rgb >> 8) & 0xFF;
        let b = rgb & 0xFF;
        match self.pixel_format {
            // PixelRedGreenBlueReserved8BitPerColor: byte0=R,1=G,2=B
            0 => r | (g << 8) | (b << 16),
            // PixelBlueGreenRedReserved8BitPerColor: byte0=B,1=G,2=R
            1 => b | (g << 8) | (r << 16),
            // PixelBitMask: place each channel under its mask.
            2 => {
                let place = |v: u32, mask: u32| -> u32 {
                    if mask == 0 {
                        return 0;
                    }
                    let shift = mask.trailing_zeros();
                    let bits = mask.count_ones();
                    let scaled = if bits >= 8 {
                        v << (bits - 8)
                    } else {
                        v >> (8 - bits)
                    };
                    (scaled << shift) & mask
                };
                place(r, self.masks[0]) | place(g, self.masks[1]) | place(b, self.masks[2])
            }
            _ => b | (g << 8) | (r << 16),
        }
    }

    /// Current drawing surface: the back buffer while composing a
    /// scene, otherwise the real framebuffer. Back-buffer rows are
    /// tightly packed (stride == width).
    fn surface(&self) -> (*mut u32, u32, bool) {
        match unsafe { *ptr::addr_of!(DRAW_TARGET) } {
            Some(buf) => (buf, self.width, true),
            None => (self.fb, self.stride, false),
        }
    }

    fn put_pixel(&self, x: u32, y: u32, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let (base, stride, is_back) = self.surface();
        let offset = (y as usize) * (stride as usize) + (x as usize);
        if !is_back && offset.saturating_mul(4).saturating_add(4) > self.fb_size {
            return;
        }
        unsafe {
            let p = base.add(offset);
            ptr::write_volatile(p, self.encode(rgb));
        }
    }

    /// Signed-coordinate fill_rect: clips against the screen, so
    /// windows may hang partially off an edge while being dragged.
    fn fill_rect_i(&self, x: i32, y: i32, w: u32, h: u32, rgb: u32) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w as i32).min(self.width as i32);
        let y1 = (y + h as i32).min(self.height as i32);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        self.fill_rect(x0 as u32, y0 as u32, (x1 - x0) as u32, (y1 - y0) as u32, rgb);
    }

    fn fill_rect(&self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
        let x_end = core::cmp::min(x.saturating_add(w), self.width);
        let y_end = core::cmp::min(y.saturating_add(h), self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        let v = self.encode(rgb);
        let (base, stride, is_back) = self.surface();
        for yy in y..y_end {
            let row_off = (yy as usize) * (stride as usize) + (x as usize);
            let span = (x_end - x) as usize;
            if !is_back && row_off.saturating_add(span).saturating_mul(4) > self.fb_size {
                break;
            }
            unsafe {
                let mut p = base.add(row_off);
                for _ in x..x_end {
                    ptr::write_volatile(p, v);
                    p = p.add(1);
                }
            }
        }
    }

    fn draw_text_i(&self, x: i32, y: i32, s: &str, rgb: u32, scale: u32) {
        // draw_char clips per fill_rect, but negative origins would
        // wrap; only draw when the text origin is on screen (window
        // clamping keeps title bars reachable anyway).
        if x < 0 || y < 0 {
            return;
        }
        self.draw_text(x as u32, y as u32, s, rgb, scale);
    }

    fn fill_circle(&self, cx: i32, cy: i32, r: i32, rgb: u32) {
        let mut dy = -r;
        while dy <= r {
            let mut dx = -r;
            while dx <= r {
                if dx * dx + dy * dy <= r * r {
                    let x = cx + dx;
                    let y = cy + dy;
                    if x >= 0 && y >= 0 {
                        self.put_pixel(x as u32, y as u32, rgb);
                    }
                }
                dx += 1;
            }
            dy += 1;
        }
    }

    fn draw_char(&self, x: u32, y: u32, b: u8, rgb: u32, scale: u32) {
        let rows = font::glyph(b);
        for (ry, bits) in rows.iter().enumerate() {
            for cx in 0..5u32 {
                if bits & (1 << (4 - cx)) != 0 {
                    self.fill_rect(x + cx * scale, y + ry as u32 * scale, scale, scale, rgb);
                }
            }
        }
    }

    fn draw_text(&self, x: u32, y: u32, s: &str, rgb: u32, scale: u32) {
        let mut cx = x;
        for b in s.bytes() {
            self.draw_char(cx, y, b, rgb, scale);
            cx += 6 * scale;
        }
    }

    fn text_width(s: &str, scale: u32) -> u32 {
        s.len() as u32 * 6 * scale
    }
}

/// Interpolate between two 0xRRGGBB colours; t in 0..=256.
fn lerp_color(a: u32, b: u32, t: u32) -> u32 {
    let ch = |shift: u32| -> u32 {
        let av = (a >> shift) & 0xFF;
        let bv = (b >> shift) & 0xFF;
        (av * (256 - t) + bv * t) / 256
    };
    (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

/// Format a u32 into a caller buffer, returning the filled slice as &str.
fn fmt_u32<'a>(buf: &'a mut [u8; 16], mut v: u32) -> &'a str {
    let mut i = buf.len();
    if v == 0 {
        buf[i - 1] = b'0';
        i -= 1;
    }
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}

// ---------------------------------------------------------------------------
// Terminal: a character grid rendered into the window by the gfx layer.
// ---------------------------------------------------------------------------

const MAX_COLS: usize = 120;
const MAX_ROWS: usize = 40;

struct Terminal {
    grid: [[u8; MAX_COLS]; MAX_ROWS],
    colors: [[u32; MAX_COLS]; MAX_ROWS],
    cols: usize,
    rows: usize,
    cx: usize,
    cy: usize,
    cur_color: u32,
}

impl Terminal {
    const fn new() -> Self {
        Terminal {
            grid: [[b' '; MAX_COLS]; MAX_ROWS],
            colors: [[COL_WHITE; MAX_COLS]; MAX_ROWS],
            cols: 80,
            rows: 24,
            cx: 0,
            cy: 0,
            cur_color: COL_WHITE,
        }
    }

    fn clear(&mut self) {
        self.grid = [[b' '; MAX_COLS]; MAX_ROWS];
        self.cx = 0;
        self.cy = 0;
    }

    fn scroll_up(&mut self) {
        for y in 0..self.rows - 1 {
            self.grid[y] = self.grid[y + 1];
            self.colors[y] = self.colors[y + 1];
        }
        self.grid[self.rows - 1] = [b' '; MAX_COLS];
        self.colors[self.rows - 1] = [COL_WHITE; MAX_COLS];
    }

    fn newline(&mut self) {
        self.cx = 0;
        if self.cy + 1 >= self.rows {
            self.scroll_up();
        } else {
            self.cy += 1;
        }
    }

    fn put_byte(&mut self, b: u8) {
        match b {
            b'\n' => self.newline(),
            b'\r' => self.cx = 0,
            0x08 => {
                // Backspace: step back and erase.
                if self.cx > 0 {
                    self.cx -= 1;
                    self.grid[self.cy][self.cx] = b' ';
                }
            }
            0x20..=0x7E => {
                if self.cx >= self.cols {
                    self.newline();
                }
                self.grid[self.cy][self.cx] = b;
                self.colors[self.cy][self.cx] = self.cur_color;
                self.cx += 1;
                if self.cx >= self.cols {
                    self.newline();
                }
            }
            _ => {}
        }
    }
}

// Global OS state (single-threaded UEFI app; no interrupts yet).
static mut GFX: Option<Screen> = None;
static mut TERM: Terminal = Terminal::new();

fn gfx() -> Option<Screen> {
    unsafe { *ptr::addr_of!(GFX) }
}

/// Move the stored framebuffer pointer into the direct map.
/// Called once from kernel_init_high after the higher-half
/// transition: the loader phase captured the GOP base as a
/// physical address, and identity mappings no longer exist.
pub fn relocate_framebuffer() {
    unsafe {
        if let Some(scr) = &mut *ptr::addr_of_mut!(GFX) {
            scr.fb = kernel::phys_to_virt(scr.fb as u64) as *mut u32;
        }
    }
}

// ---------------------------------------------------------------------------
// Desktop scene drawing
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Window manager: draggable shell + about windows, taskbar, live cursor.
//
// Rendering model (no full-framebuffer redraw per mouse packet):
//   * BG_BUF   - cached desktop background (gradient + circles),
//                rendered once.
//   * BACK_BUF - compose target: copy BG, draw windows + taskbar,
//                then blit only the dirty rectangle to the real
//                framebuffer. Used for drags, focus/minimise changes,
//                and prints that would land under the about window.
//   * Cursor   - save/restore of the pixels under the arrow, so plain
//                mouse motion touches only a 36x54 patch.
// All GUI drawing runs under the console lock with IF=0 (see
// with_console_lock), so prints from other tasks cannot interleave.
// ---------------------------------------------------------------------------

static mut DRAW_TARGET: Option<*mut u32> = None;
static mut BG_BUF: Option<*mut u32> = None;
static mut BACK_BUF: Option<*mut u32> = None;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinId {
    Shell,
    About,
}

struct Gui {
    ready: bool,
    // Shell window position (size fixed at init from Screen).
    win_x: i32,
    win_y: i32,
    shell_visible: bool,
    // About window.
    about_x: i32,
    about_y: i32,
    about_open: bool,
    top: WinId,
    // Cursor.
    cur_x: i32,
    cur_y: i32,
    buttons: u8,
    cursor_saved: bool,
    saved_x: i32,
    saved_y: i32,
    // Drag state.
    dragging: Option<WinId>,
    drag_off_x: i32,
    drag_off_y: i32,
}

impl Gui {
    const fn new() -> Self {
        Gui {
            ready: false,
            win_x: 0,
            win_y: 0,
            shell_visible: true,
            about_x: 0,
            about_y: 0,
            about_open: false,
            top: WinId::Shell,
            cur_x: 0,
            cur_y: 0,
            buttons: 0,
            cursor_saved: false,
            saved_x: 0,
            saved_y: 0,
            dragging: None,
            drag_off_x: 0,
            drag_off_y: 0,
        }
    }
}

static mut GUI: Gui = Gui::new();
// Raw encoded pixels under the cursor (max 12x18 cells at scale 3).
static mut CURSOR_BG: [u32; 36 * 54] = [0; 36 * 54];

fn gui() -> &'static mut Gui {
    unsafe { &mut *ptr::addr_of_mut!(GUI) }
}

fn title_h(s: &Screen) -> u32 {
    18 * s.scale
}
fn taskbar_h(s: &Screen) -> u32 {
    16 * s.scale
}
fn about_w(s: &Screen) -> u32 {
    215 * s.scale
}
fn about_h(s: &Screen) -> u32 {
    118 * s.scale
}

/// (x, y, w, h) of a window in screen coordinates.
fn win_rect(s: &Screen, id: WinId) -> (i32, i32, u32, u32) {
    let g = gui();
    match id {
        WinId::Shell => (g.win_x, g.win_y, s.win_w, s.win_h),
        WinId::About => (g.about_x, g.about_y, about_w(s), about_h(s)),
    }
}

fn win_visible(id: WinId) -> bool {
    let g = gui();
    match id {
        WinId::Shell => g.shell_visible,
        WinId::About => g.about_open,
    }
}

/// Terminal inset origin, following the shell window.
fn term_origin(s: &Screen) -> (i32, i32) {
    let g = gui();
    (
        g.win_x + 14 * s.scale as i32,
        g.win_y + title_h(s) as i32 + 10 * s.scale as i32,
    )
}

fn gui_init(s: &Screen) {
    let g = gui();
    if g.ready {
        return;
    }
    g.win_x = s.win_x as i32;
    g.win_y = s.win_y as i32;
    g.about_x = (s.width / 3) as i32;
    g.about_y = (s.height / 4) as i32;
    g.cur_x = (s.width * 2 / 3) as i32;
    g.cur_y = (s.height * 2 / 3) as i32;
    g.ready = true;
    // Allocate background + back buffers from the frame allocator
    // (reached through the direct map). If this fails we fall back
    // to drawing the background directly every compose (slower,
    // still correct).
    let bytes = s.width as usize * s.height as usize * 4;
    let frames = (bytes + 4095) / 4096;
    if let Some(bg) = kernel::alloc_frames(frames) {
        if let Some(back) = kernel::alloc_frames(frames) {
            let bg = kernel::phys_to_virt(bg) as *mut u32;
            let back = kernel::phys_to_virt(back) as *mut u32;
            unsafe {
                *ptr::addr_of_mut!(BG_BUF) = Some(bg);
                *ptr::addr_of_mut!(BACK_BUF) = Some(back);
            }
            render_background(s, bg);
            klog!(
                "[kernel] window manager: {}x{} back buffers ({} MiB), mouse cursor live",
                s.width,
                s.height,
                bytes * 2 / (1024 * 1024)
            );
            return;
        }
    }
    klog!("[kernel] window manager: no back buffer (frame alloc failed), direct draw");
}

fn render_background(s: &Screen, buf: *mut u32) {
    unsafe {
        *ptr::addr_of_mut!(DRAW_TARGET) = Some(buf);
    }
    draw_background(s);
    unsafe {
        *ptr::addr_of_mut!(DRAW_TARGET) = None;
    }
}

fn draw_background(s: &Screen) {
    // Vertical gradient desktop background: deep navy -> teal.
    for y in 0..s.height {
        let t = if s.height > 1 {
            y * 256 / (s.height - 1)
        } else {
            0
        };
        s.fill_rect(0, y, s.width, 1, lerp_color(0x0B1026, 0x0E4D5C, t));
    }
    // Decorative soft circles behind the windows.
    let r = (s.width / 7) as i32;
    s.fill_circle((s.width / 8) as i32, (s.height / 6) as i32, r, 0x14324A);
    s.fill_circle(
        (s.width - s.width / 10) as i32,
        (s.height - s.height / 5) as i32,
        r * 2 / 3,
        0x123E4A,
    );
    s.fill_circle(
        (s.width - s.width / 6) as i32,
        (s.height / 8) as i32,
        r / 2,
        0x1A2A52,
    );
}

/// Traffic-light dot centres for a window: (red, yellow, green) x, y, r.
fn traffic_dots(s: &Screen, id: WinId) -> ([i32; 3], i32, i32) {
    let (x, y, _, _) = win_rect(s, id);
    let cy = y + (title_h(s) / 2) as i32;
    let mut xs = [0i32; 3];
    for i in 0..3 {
        xs[i] = x + (14 + 18 * i as u32) as i32 * s.scale as i32;
    }
    (xs, cy, (5 * s.scale) as i32)
}

fn draw_window_frame(s: &Screen, id: WinId, title: &str, focused: bool) {
    let (x, y, w, h) = win_rect(s, id);
    // Shadow, then body.
    s.fill_rect_i(x + 10, y + 12, w, h, 0x05080F);
    s.fill_rect_i(x, y, w, h, COL_WINDOW_BG);
    // Title bar gradient: bright when focused, muted otherwise.
    let th = title_h(s);
    let (c0, c1) = if focused {
        (0x1D4ED8, 0x0E7490)
    } else {
        (0x334155, 0x1E3A4C)
    };
    for dx in 0..w {
        let t = if w > 1 { dx * 256 / (w - 1) } else { 0 };
        s.fill_rect_i(x + dx as i32, y, 1, th, lerp_color(c0, c1, t));
    }
    let (xs, cy, r) = traffic_dots(s, id);
    for (i, c) in [0xEF4444u32, 0xF59E0B, 0x22C55E].iter().enumerate() {
        let col = if focused { *c } else { 0x64748B };
        s.fill_circle(xs[i], cy, r, col);
    }
    let ty = y + ((th - 7 * s.scale) / 2) as i32;
    s.draw_text_i(
        x + 62 * s.scale as i32,
        ty,
        title,
        if focused { COL_WHITE } else { 0x94A3B8 },
        s.scale,
    );
}

fn draw_shell_window(s: &Screen) {
    if !win_visible(WinId::Shell) {
        return;
    }
    let focused = gui().top == WinId::Shell;
    draw_window_frame(s, WinId::Shell, "MuseOS 0.28.0 - Rust Kernel Shell", focused);
    let (tx, ty) = term_origin(s);
    s.fill_rect_i(tx - 6, ty - 6, s.term_w + 12, s.term_h + 12, 0x05070C);
    redraw_terminal(s);
}

fn draw_about_window(s: &Screen) {
    if !win_visible(WinId::About) {
        return;
    }
    let focused = gui().top == WinId::About;
    draw_window_frame(s, WinId::About, "About MuseOS", focused);
    let (x, y, _, _) = win_rect(s, WinId::About);
    let sc = s.scale;
    let mut ly = y + title_h(s) as i32 + 14 * sc as i32;
    let lx = x + 16 * sc as i32;
    let lines: [(&str, u32); 7] = [
        ("MuseOS 0.28.0", COL_CYAN),
        ("A bootable Rust kernel.", COL_WHITE),
        ("", COL_WHITE),
        ("Drag title bars to move windows.", COL_WHITE),
        ("Red/yellow dots hide a window,", COL_WHITE),
        ("taskbar buttons bring it back.", COL_WHITE),
        ("Green dot: reset shell position.", COL_GREEN),
    ];
    for (text, color) in lines {
        if !text.is_empty() {
            s.draw_text_i(lx, ly, text, color, sc);
        }
        ly += 11 * sc as i32;
    }
}

/// Taskbar button rectangles: (shell, about) as (x, w); y/h from bar.
fn taskbar_buttons(s: &Screen) -> [(i32, u32); 2] {
    let sc = s.scale as i32;
    [
        (78 * sc, 34 * s.scale),
        (116 * sc, 34 * s.scale),
    ]
}

fn draw_taskbar(s: &Screen) {
    let bar_h = taskbar_h(s);
    let bar_y = s.height - bar_h;
    s.fill_rect(0, bar_y, s.width, bar_h, 0x0A0F1E);
    s.fill_rect(0, bar_y, s.width, 2, 0x1E3A5F);
    let by = bar_y + (bar_h - 7 * s.scale) / 2;
    s.draw_text(12 * s.scale, by, "MuseOS", COL_CYAN, s.scale);
    // Window buttons: highlighted when the window is visible+focused,
    // dimmed when hidden.
    let g = gui();
    let labels = ["Shell", "About"];
    let states = [
        (g.shell_visible, g.top == WinId::Shell),
        (g.about_open, g.top == WinId::About),
    ];
    for (i, (bx, bw)) in taskbar_buttons(s).iter().enumerate() {
        let (visible, focused) = states[i];
        let bg = if visible && focused {
            0x1D4ED8
        } else if visible {
            0x1E293B
        } else {
            0x111827
        };
        s.fill_rect_i(*bx, bar_y as i32 + 2, *bw, bar_h - 4, bg);
        let tx = bx + ((*bw - Screen::text_width(labels[i], s.scale)) / 2) as i32;
        s.draw_text_i(
            tx,
            by as i32,
            labels[i],
            if visible { COL_WHITE } else { 0x64748B },
            s.scale,
        );
    }
    draw_taskbar_uptime(s);
    // Resolution on the right side of the taskbar.
    let mut b1 = [0u8; 16];
    let mut b2 = [0u8; 16];
    let mut label = [0u8; 32];
    let mut n = 0usize;
    for part in [
        fmt_u32(&mut b1, s.width).as_bytes(),
        b"x".as_slice(),
        fmt_u32(&mut b2, s.height).as_bytes(),
        b" GOP".as_slice(),
    ] {
        label[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    let label = unsafe { core::str::from_utf8_unchecked(&label[..n]) };
    let lx = s.width.saturating_sub(Screen::text_width(label, s.scale) + 12 * s.scale);
    s.draw_text(lx, by, label, COL_WHITE, s.scale);
}

/// Compose the whole scene into the back buffer (or directly, if no
/// buffer) and blit `dirty` (x, y, w, h) to the framebuffer.
/// Cursor must be hidden by the caller; it is shown again here.
fn compose_and_blit(s: &Screen, dirty: Option<(i32, i32, u32, u32)>) {
    gui_init(s);
    cursor_hide(s);
    let back = unsafe { *ptr::addr_of!(BACK_BUF) };
    let bg = unsafe { *ptr::addr_of!(BG_BUF) };
    match (back, bg) {
        (Some(back), Some(bg)) => {
            let px = s.width as usize * s.height as usize;
            unsafe {
                ptr::copy_nonoverlapping(bg, back, px);
                *ptr::addr_of_mut!(DRAW_TARGET) = Some(back);
            }
            draw_windows_and_taskbar(s);
            unsafe {
                *ptr::addr_of_mut!(DRAW_TARGET) = None;
            }
            blit_rect(s, back, dirty);
        }
        _ => {
            draw_background(s);
            draw_windows_and_taskbar(s);
        }
    }
    cursor_show(s);
}

fn draw_windows_and_taskbar(s: &Screen) {
    // Bottom window first, focused/top window last (z-order).
    let top = gui().top;
    let bottom = if top == WinId::Shell { WinId::About } else { WinId::Shell };
    for id in [bottom, top] {
        match id {
            WinId::Shell => draw_shell_window(s),
            WinId::About => draw_about_window(s),
        }
    }
    draw_taskbar(s);
}

fn blit_rect(s: &Screen, back: *mut u32, dirty: Option<(i32, i32, u32, u32)>) {
    let (x, y, w, h) = dirty.unwrap_or((0, 0, s.width, s.height));
    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = (x + w as i32).min(s.width as i32);
    let y1 = (y + h as i32).min(s.height as i32);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let span = (x1 - x0) as usize;
    for yy in y0..y1 {
        let src_off = yy as usize * s.width as usize + x0 as usize;
        let dst_off = yy as usize * s.stride as usize + x0 as usize;
        if dst_off.saturating_add(span).saturating_mul(4) > s.fb_size {
            break;
        }
        unsafe {
            ptr::copy_nonoverlapping(back.add(src_off), s.fb.add(dst_off), span);
        }
    }
}

/// Full desktop redraw (boot, `gfx`, `clear`).
fn draw_scene(s: &Screen) {
    compose_and_blit(s, None);
}

// ---------------------------------------------------------------------------
// Cursor: save/restore background patch, draw arrow on top.
// ---------------------------------------------------------------------------

const CURSOR_ART: [&str; 18] = [
    "o...........",
    "oo..........",
    "o#o.........",
    "o##o........",
    "o###o.......",
    "o####o......",
    "o#####o.....",
    "o######o....",
    "o#######o...",
    "o########o..",
    "o#####oooo..",
    "o##o##o.....",
    "o#o.o##o....",
    "oo..o##o....",
    "o....o##o...",
    ".....o##o...",
    "......oo....",
    "............",
];

fn cursor_size(s: &Screen) -> (u32, u32) {
    (12 * s.scale, 18 * s.scale)
}

fn cursor_show(s: &Screen) {
    let g = gui();
    if g.cursor_saved {
        return;
    }
    let (cw, ch) = cursor_size(s);
    // Save the framebuffer patch under the cursor (raw encoded px).
    for ry in 0..ch {
        for rx in 0..cw {
            let x = g.cur_x + rx as i32;
            let y = g.cur_y + ry as i32;
            let v = if x >= 0 && y >= 0 && (x as u32) < s.width && (y as u32) < s.height {
                let off = y as usize * s.stride as usize + x as usize;
                if off.saturating_mul(4).saturating_add(4) <= s.fb_size {
                    unsafe { ptr::read_volatile(s.fb.add(off)) }
                } else {
                    0
                }
            } else {
                0
            };
            unsafe {
                (*ptr::addr_of_mut!(CURSOR_BG))[(ry * cw + rx) as usize] = v;
            }
        }
    }
    g.saved_x = g.cur_x;
    g.saved_y = g.cur_y;
    g.cursor_saved = true;
    // Draw the arrow (directly to the framebuffer).
    for (ry, row) in CURSOR_ART.iter().enumerate() {
        for (rx, chb) in row.bytes().enumerate() {
            let color = match chb {
                b'#' => 0xFFFFFF,
                b'o' => 0x111111,
                _ => continue,
            };
            s.fill_rect_i(
                g.cur_x + rx as i32 * s.scale as i32,
                g.cur_y + ry as i32 * s.scale as i32,
                s.scale,
                s.scale,
                color,
            );
        }
    }
}

fn cursor_hide(s: &Screen) {
    let g = gui();
    if !g.cursor_saved {
        return;
    }
    let (cw, ch) = cursor_size(s);
    for ry in 0..ch {
        for rx in 0..cw {
            let x = g.saved_x + rx as i32;
            let y = g.saved_y + ry as i32;
            if x >= 0 && y >= 0 && (x as u32) < s.width && (y as u32) < s.height {
                let off = y as usize * s.stride as usize + x as usize;
                if off.saturating_mul(4).saturating_add(4) <= s.fb_size {
                    let v = unsafe { (*ptr::addr_of!(CURSOR_BG))[(ry * cw + rx) as usize] };
                    unsafe { ptr::write_volatile(s.fb.add(off), v) };
                }
            }
        }
    }
    g.cursor_saved = false;
}

/// Does the cursor patch overlap a rectangle? (print fast-path check)
fn cursor_overlaps(s: &Screen, x: i32, y: i32, w: u32, h: u32) -> bool {
    let g = gui();
    let (cw, ch) = cursor_size(s);
    g.cur_x < x + w as i32
        && g.cur_x + cw as i32 > x
        && g.cur_y < y + h as i32
        && g.cur_y + ch as i32 > y
}

// ---------------------------------------------------------------------------
// Mouse event handling (shell task, under the console lock)
// ---------------------------------------------------------------------------

fn clamp_window(s: &Screen, id: WinId) {
    let (_, _, w, _h) = win_rect(s, id);
    let g = gui();
    let (px, py) = match id {
        WinId::Shell => (&mut g.win_x, &mut g.win_y),
        WinId::About => (&mut g.about_x, &mut g.about_y),
    };
    // Keep the title bar reachable and above the taskbar.
    let min_x = -(w as i32) + 120 * s.scale as i32;
    let max_x = s.width as i32 - 40 * s.scale as i32;
    let max_y = s.height as i32 - taskbar_h(s) as i32 - title_h(s) as i32;
    *px = (*px).clamp(min_x, max_x);
    *py = (*py).clamp(0, max_y.max(0));
}

fn point_in(x: i32, y: i32, rx: i32, ry: i32, rw: u32, rh: u32) -> bool {
    x >= rx && x < rx + rw as i32 && y >= ry && y < ry + rh as i32
}

/// Union of two rectangles (for dirty-region blits), with shadow slack.
fn rect_union(
    a: (i32, i32, u32, u32),
    b: (i32, i32, u32, u32),
) -> (i32, i32, u32, u32) {
    let x0 = a.0.min(b.0) - 4;
    let y0 = a.1.min(b.1) - 4;
    let x1 = (a.0 + a.2 as i32).max(b.0 + b.2 as i32) + 16;
    let y1 = (a.1 + a.3 as i32).max(b.1 + b.3 as i32) + 16;
    (x0, y0, (x1 - x0) as u32, (y1 - y0) as u32)
}

/// Handle a left-button press at the current cursor position.
/// Returns a dirty rect if the scene needs recomposing.
fn gui_press(s: &Screen) -> Option<(i32, i32, u32, u32)> {
    let (cx, cy) = (gui().cur_x, gui().cur_y);
    // Taskbar buttons first (they sit above windows visually).
    let bar_y = (s.height - taskbar_h(s)) as i32;
    if cy >= bar_y {
        for (i, (bx, bw)) in taskbar_buttons(s).iter().enumerate() {
            if point_in(cx, cy, *bx, bar_y, *bw, taskbar_h(s)) {
                let id = if i == 0 { WinId::Shell } else { WinId::About };
                let g = gui();
                let visible = win_visible(id);
                if visible && g.top == id {
                    // Clicking the focused window's button minimises it.
                    match id {
                        WinId::Shell => g.shell_visible = false,
                        WinId::About => g.about_open = false,
                    }
                    g.top = if id == WinId::Shell { WinId::About } else { WinId::Shell };
                } else {
                    match id {
                        WinId::Shell => g.shell_visible = true,
                        WinId::About => g.about_open = true,
                    }
                    g.top = id;
                }
                return Some((0, 0, s.width, s.height));
            }
        }
        return None;
    }
    // Windows, top first.
    let top = gui().top;
    let bottom = if top == WinId::Shell { WinId::About } else { WinId::Shell };
    for id in [top, bottom] {
        if !win_visible(id) {
            continue;
        }
        let (x, y, w, h) = win_rect(s, id);
        if !point_in(cx, cy, x, y, w, h) {
            continue;
        }
        gui().top = id;
        // Traffic lights.
        let (xs, dy, r) = traffic_dots(s, id);
        for (i, dx) in xs.iter().enumerate() {
            let ddx = cx - dx;
            let ddy = cy - dy;
            if ddx * ddx + ddy * ddy <= (r + 2) * (r + 2) {
                let g = gui();
                match (id, i) {
                    // Red / yellow: hide the window (taskbar restores).
                    (_, 0) | (_, 1) => match id {
                        WinId::Shell => g.shell_visible = false,
                        WinId::About => g.about_open = false,
                    },
                    // Green on shell: reset to the default position.
                    (WinId::Shell, _) => {
                        g.win_x = s.win_x as i32;
                        g.win_y = s.win_y as i32;
                    }
                    (WinId::About, _) => {
                        g.about_x = (s.width / 3) as i32;
                        g.about_y = (s.height / 4) as i32;
                    }
                }
                if !win_visible(id) {
                    g.top = if id == WinId::Shell { WinId::About } else { WinId::Shell };
                }
                return Some((0, 0, s.width, s.height));
            }
        }
        // Title bar: start dragging.
        if cy < y + title_h(s) as i32 {
            let g = gui();
            g.dragging = Some(id);
            g.drag_off_x = cx - x;
            g.drag_off_y = cy - y;
        }
        // Any window click may change focus colours.
        return Some((0, 0, s.width, s.height));
    }
    None
}

/// Drain queued mouse events, update cursor/windows, redraw once.
/// Called from the shell idle loop; takes the console lock so prints
/// from other tasks cannot interleave with the redraw.
fn gui_poll() {
    let s = match gfx() {
        Some(s) => s,
        None => {
            while kernel::mouse_poll().is_some() {}
            return;
        }
    };
    // Fast path: nothing queued.
    // (mouse_poll is cheap; peek by draining into a small stack buf.)
    let mut events = [kernel::MouseEvent { dx: 0, dy: 0, buttons: 0, wheel: 0 }; 32];
    let mut n = 0;
    while n < events.len() {
        match kernel::mouse_poll() {
            Some(ev) => {
                events[n] = ev;
                n += 1;
            }
            None => break,
        }
    }
    if n == 0 {
        return;
    }
    with_console_lock(|| {
        gui_init(&s);
        let mut dirty: Option<(i32, i32, u32, u32)> = None;
        let mut cursor_moved = false;
        for ev in &events[..n] {
            let g = gui();
            let old_buttons = g.buttons;
            if ev.dx != 0 || ev.dy != 0 {
                g.cur_x = (g.cur_x + ev.dx).clamp(0, s.width as i32 - 1);
                g.cur_y = (g.cur_y + ev.dy).clamp(0, s.height as i32 - 1);
                cursor_moved = true;
                if let Some(id) = g.dragging {
                    let before = win_rect(&s, id);
                    let (nx, ny) = (g.cur_x - g.drag_off_x, g.cur_y - g.drag_off_y);
                    match id {
                        WinId::Shell => {
                            g.win_x = nx;
                            g.win_y = ny;
                        }
                        WinId::About => {
                            g.about_x = nx;
                            g.about_y = ny;
                        }
                    }
                    clamp_window(&s, id);
                    let after = win_rect(&s, id);
                    let u = rect_union(before, after);
                    dirty = Some(match dirty {
                        Some(d) => rect_union(d, u),
                        None => u,
                    });
                }
            }
            // Wheel over the shell window scrolls the terminal view
            // history is not kept; use it as PageUp/Down substitute:
            // ignore for now, but count it in `mouse` output.
            let _ = ev.wheel;
            g.buttons = ev.buttons;
            let left_now = ev.buttons & 1 != 0;
            let left_was = old_buttons & 1 != 0;
            if left_now && !left_was {
                if let Some(d) = gui_press(&s) {
                    dirty = Some(match dirty {
                        Some(prev) => rect_union(prev, d),
                        None => d,
                    });
                }
            } else if !left_now && left_was {
                gui().dragging = None;
            }
        }
        match dirty {
            Some(d) => compose_and_blit(&s, Some(d)),
            None if cursor_moved => {
                cursor_hide(&s);
                cursor_show(&s);
            }
            None => {}
        }
    });
}

fn redraw_terminal(s: &Screen) {
    let (tx, ty) = term_origin(s);
    s.fill_rect_i(tx, ty, s.term_w, s.term_h, COL_TERM_BG);
    let term = unsafe { &*ptr::addr_of!(TERM) };
    for y in 0..term.rows {
        for x in 0..term.cols {
            let b = term.grid[y][x];
            if b != b' ' && tx >= 0 && ty >= 0 {
                s.draw_char(
                    (tx + x as i32 * s.char_w() as i32) as u32,
                    (ty + y as i32 * s.char_h() as i32) as u32,
                    b,
                    term.colors[y][x],
                    s.scale,
                );
            }
        }
    }
    // Block cursor under the current cell.
    if tx >= 0 && ty >= 0 {
        let cx = tx + term.cx as i32 * s.char_w() as i32;
        let cy = ty + term.cy as i32 * s.char_h() as i32 + 8 * s.scale as i32;
        s.fill_rect_i(cx, cy, 5 * s.scale, s.scale, COL_GREEN);
    }
}

// ---------------------------------------------------------------------------
// GOP initialisation
// ---------------------------------------------------------------------------

/// Validate the GOP's current mode and build a Screen from it.
/// None for blt-only, bogus masks, an undersized framebuffer, or
/// geometry too small for the desktop.
unsafe fn screen_from_current_mode(gop: *mut GraphicsOutput) -> Option<Screen> {
    let mode = (*gop).mode;
    if mode.is_null() || (*mode).info.is_null() {
        return None;
    }
    let info = *(*mode).info;
    if info.pixel_format > 2 || (*mode).frame_buffer_base == 0 {
        return None;
    }
    if info.pixel_format == 2 {
        let [rm, gm, bm, _] = info.pixel_information;
        if (rm | gm | bm) == 0 || (rm & gm) != 0 || (rm & bm) != 0 || (gm & bm) != 0 {
            return None;
        }
    }
    let (w, h) = (info.horizontal_resolution, info.vertical_resolution);
    if w < 320 || h < 240 {
        return None;
    }
    let stride = if info.pixels_per_scan_line >= w {
        info.pixels_per_scan_line
    } else {
        w
    };
    let fb_size = (*mode).frame_buffer_size;
    let required_fb = (stride as usize)
        .checked_mul(h as usize)
        .and_then(|px| px.checked_mul(4));
    match required_fb {
        Some(need) if fb_size >= need => {}
        _ => return None,
    }
    // 0.25.0: scale follows the panel — 4K laptop panels get 4,
    // small/old panels get 1 so the terminal still fits.
    let scale = if w >= 3200 {
        4
    } else if w >= 1600 {
        3
    } else if w >= 1100 {
        2
    } else {
        1
    };
    let win_x = w / 12;
    let win_y = h / 12;
    let win_w = w.checked_sub(2 * win_x)?;
    let win_h = h
        .checked_sub(win_y)?
        .checked_sub(16 * scale)?
        .checked_sub(h / 16)?; // leave room for taskbar
    let title_h = 18 * scale;
    let term_w = win_w.checked_sub(28 * scale)?;
    let term_h = win_h.checked_sub(title_h)?.checked_sub(20 * scale)?;
    if term_w < 6 * scale || term_h < 9 * scale {
        return None;
    }
    let cols = core::cmp::min(term_w / (6 * scale), MAX_COLS as u32);
    let rows = core::cmp::min(term_h / (9 * scale), MAX_ROWS as u32);
    Some(Screen {
        fb: (*mode).frame_buffer_base as *mut u32,
        width: w,
        height: h,
        stride,
        pixel_format: info.pixel_format,
        masks: info.pixel_information,
        scale,
        win_x,
        win_y,
        win_w,
        win_h,
        term_w,
        term_h,
        cols,
        rows,
        fb_size,
        mode_number: (*mode).mode,
        max_mode: (*mode).max_mode,
    })
}

fn init_graphics(st: *mut SystemTable) -> Option<Screen> {
    unsafe {
        let bs = (*st).boot_services;
        if bs.is_null() {
            return None;
        }
        let mut iface: *mut c_void = ptr::null_mut();
        let status = ((*bs).locate_protocol)(&GOP_GUID, ptr::null_mut(), &mut iface);
        if status != EFI_SUCCESS || iface.is_null() {
            return None;
        }
        let gop = iface as *mut GraphicsOutput;
        let mode = (*gop).mode;
        if mode.is_null() || (*mode).info.is_null() {
            return None;
        }
        let max_mode = (*mode).max_mode;
        let current = (*mode).mode;

        // Candidate modes with a linear framebuffer. Preference
        // (0.25.0): largest mode that fits 1920x1080 first; if
        // the panel only offers bigger modes (2560x1440 / 4K
        // laptops), the smallest of those — previously such
        // machines kept whatever mode firmware left, even a
        // blt-only or unusable one, and lost the display.
        // MaxMode is the highest mode index on some firmware and
        // the mode count on others; querying one past the end
        // just fails and is skipped.
        let mut cand: [(u32, u32, u32); 64] = [(0, 0, 0); 64]; // (mode, w, h)
        let mut ncand = 0usize;
        for m in 0..=max_mode.min(255) {
            let mut size: usize = 0;
            let mut info: *mut GopModeInfo = ptr::null_mut();
            let st_q = ((*gop).query_mode)(gop, m, &mut size, &mut info);
            if st_q != EFI_SUCCESS || info.is_null() {
                continue;
            }
            let inf = *info;
            let _ = ((*bs).free_pool)(info as *mut c_void);
            if inf.pixel_format > 2 {
                continue; // PixelBltOnly / unknown: no linear fb
            }
            let (w, h) = (inf.horizontal_resolution, inf.vertical_resolution);
            if w < 320 || h < 240 {
                continue;
            }
            if ncand < cand.len() {
                cand[ncand] = (m, w, h);
                ncand += 1;
            }
        }
        // Sort by preference key: fits-1080p group first (area
        // descending), then larger modes (area ascending).
        let key = |w: u32, h: u32| -> (u8, i64) {
            let area = w as i64 * h as i64;
            if w <= 1920 && h <= 1080 {
                (0, -area)
            } else {
                (1, area)
            }
        };
        for i in 0..ncand {
            for j in i + 1..ncand {
                if key(cand[j].1, cand[j].2) < key(cand[i].1, cand[i].2) {
                    cand.swap(i, j);
                }
            }
        }
        // Try candidates in order; a SetMode failure or an
        // invalid resulting mode falls through to the next, and
        // finally to whatever mode firmware left us in.
        for &(m, _, _) in &cand[..ncand] {
            if m != current && ((*gop).set_mode)(gop, m) != EFI_SUCCESS {
                continue;
            }
            if let Some(scr) = screen_from_current_mode(gop) {
                return Some(scr);
            }
        }
        screen_from_current_mode(gop)
    }
}

// ---------------------------------------------------------------------------
// Kernel console output: graphics terminal, serial fallback if no GOP.
// (Firmware text console is gone after ExitBootServices.)
// ---------------------------------------------------------------------------

fn set_color(rgb: u32) {
    if gfx().is_some() {
        unsafe {
            (*ptr::addr_of_mut!(TERM)).cur_color = rgb;
        }
    }
}

static CONSOLE_LOCK: kernel::SpinLock = kernel::SpinLock::new();

/// Serialise console/GUI drawing across tasks and CPUs. The lock is
/// taken with local interrupts off; holders draw and return, they
/// never sleep, so hold time is bounded (a full redraw is the worst
/// case). Leaf lock: nothing else is taken while holding it except
/// the serial lock inside klog paths, which is innermost by design.
fn with_console_lock<R>(f: impl FnOnce() -> R) -> R {
    let flags = CONSOLE_LOCK.lock();
    let r = f();
    CONSOLE_LOCK.unlock(flags);
    r
}

fn print(s: &str) {
    with_console_lock(|| print_locked(s));
}

fn print_locked(s: &str) {
    if let Some(scr) = gfx() {
        unsafe {
            let term = &mut *ptr::addr_of_mut!(TERM);
            for b in s.bytes() {
                term.put_byte(b);
            }
        }
        if !gui().ready {
            redraw_terminal(&scr);
            return;
        }
        if !gui().shell_visible {
            return; // grid updated; drawn again when window returns
        }
        // If the about window overlaps the terminal, a direct terminal
        // redraw would paint over it: recompose that region instead.
        let (tx, ty) = term_origin(&scr);
        let term_rect = (tx - 6, ty - 6, scr.term_w + 12, scr.term_h + 12);
        let about_rect = win_rect(&scr, WinId::About);
        let overlap = gui().about_open
            && gui().top == WinId::About
            && rect_union(term_rect, about_rect).2
                < term_rect.2 + about_rect.2
            && term_rect.0 < about_rect.0 + about_rect.2 as i32
            && about_rect.0 < term_rect.0 + term_rect.2 as i32
            && term_rect.1 < about_rect.1 + about_rect.3 as i32
            && about_rect.1 < term_rect.1 + term_rect.3 as i32;
        if overlap {
            compose_and_blit(&scr, Some(rect_union(term_rect, about_rect)));
        } else if cursor_overlaps(&scr, term_rect.0, term_rect.1, term_rect.2, term_rect.3) {
            cursor_hide(&scr);
            redraw_terminal(&scr);
            cursor_show(&scr);
        } else {
            redraw_terminal(&scr);
        }
    } else {
        kernel::serial_write_str(s);
    }
}

/// Console output for the write syscall: terminal + serial mirror so
/// user program output is visible in the kernel log too.
/// Serial mirror line state: [user-out] prefixes only at a
/// line start, so chunked writes (sh println pieces) stay on
/// one serial line instead of gaining a newline per write.
static SERIAL_LINE_START: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

pub(crate) fn user_write(bytes: &[u8]) {
    // Sanitise: printable ASCII + newline/tab only.
    let mut buf = [0u8; 1024];
    let n = bytes.len().min(buf.len());
    for i in 0..n {
        let b = bytes[i];
        buf[i] = if b == b'\n' || b == b'\r' || b == b'\t' || b == 0x08 || (0x20..0x7F).contains(&b) {
            b
        } else {
            b'?'
        };
    }
    let text = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
    // Colour + text under one lock hold so concurrent writers on
    // other CPUs cannot interleave or steal the colour.
    with_console_lock(|| {
        set_color(COL_GREEN);
        print_locked(text);
        set_color(COL_WHITE);
    });
    use core::sync::atomic::Ordering;
    if !text.is_empty() && SERIAL_LINE_START.swap(false, Ordering::Relaxed) {
        kernel::serial_write_str("[user-out] ");
    }
    kernel::serial_write_str(text);
    if text.ends_with('\n') {
        SERIAL_LINE_START.store(true, Ordering::Relaxed);
    }
}

/// Line-discipline echo for the console tty (0.21.0): drawn
/// in white on the terminal, mirrored to serial without the
/// [user-out] prefix so typed input reads naturally in logs.
pub(crate) fn tty_echo(bytes: &[u8]) {
    let mut buf = [0u8; 64];
    let n = bytes.len().min(buf.len());
    for i in 0..n {
        let b = bytes[i];
        buf[i] = if b == b'\n' || b == b'\r' || b == b'\t' || b == 0x08
            || (0x20..0x7F).contains(&b)
        {
            b
        } else {
            b'?'
        };
    }
    let text = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
    with_console_lock(|| {
        set_color(COL_WHITE);
        print_locked(text);
    });
    kernel::serial_write_str(text);
    if text.ends_with('\n') {
        SERIAL_LINE_START.store(true, core::sync::atomic::Ordering::Relaxed);
    } else if !text.is_empty() {
        SERIAL_LINE_START.store(false, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Notice shown when a ring-3 task is killed by a fault.
pub(crate) fn user_fault_notice(task: usize, name: &str, cr2: u64) {
    use core::fmt::Write as _;
    let mut msg = alloc::string::String::new();
    let _ = writeln!(
        msg,
        "[kernel] user task {} killed: {} at cr2={:#x} (shell unaffected)",
        task, name, cr2
    );
    with_console_lock(|| {
        set_color(COL_YELLOW);
        print_locked(&msg);
        set_color(COL_WHITE);
    });
}

fn print_u64(v: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let mut v = v;
    if v == 0 {
        print("0");
        return;
    }
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    print(unsafe { core::str::from_utf8_unchecked(&buf[i..]) });
}

fn print_u32(v: u32) {
    print_u64(v as u64);
}

/// Lowercase hex without leading zeros (for kernel addresses).
fn print_hex64(v: u64) {
    let mut started = false;
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xF) as u8;
        if d != 0 || started || i == 0 {
            started = true;
            let ch = [if d < 10 { b'0' + d } else { b'a' + d - 10 }];
            print(unsafe { core::str::from_utf8_unchecked(&ch) });
        }
    }
}

fn print_pad2(v: u32) {
    if v < 10 {
        print("0");
    }
    print_u32(v);
}

fn clear_screen() {
    if let Some(scr) = gfx() {
        with_console_lock(|| {
            unsafe {
                (*ptr::addr_of_mut!(TERM)).clear();
            }
            // Clearing also brings the shell window back if hidden.
            gui().shell_visible = true;
            gui().top = WinId::Shell;
            draw_scene(&scr);
        });
    }
}

/// Live uptime in the taskbar, updated once per second by the shell loop.
fn draw_taskbar_uptime(s: &Screen) {
    let bar_h = 16 * s.scale;
    let bar_y = s.height - bar_h;
    let by = bar_y + (bar_h - 7 * s.scale) / 2;
    // Erase the uptime area (right of the taskbar window buttons).
    let x = 158 * s.scale;
    s.fill_rect(x, bar_y + 2, 60 * s.scale, bar_h - 2, 0x0A0F1E);
    let secs = kernel::uptime_secs();
    let mut buf = [0u8; 40];
    let mut n = 0usize;
    let push = |bytes: &[u8], buf: &mut [u8; 40], n: &mut usize| {
        buf[*n..*n + bytes.len()].copy_from_slice(bytes);
        *n += bytes.len();
    };
    push(b"up ", &mut buf, &mut n);
    let mut num = [0u8; 16];
    push(fmt_u32(&mut num, (secs / 3600) as u32).as_bytes(), &mut buf, &mut n);
    push(b":", &mut buf, &mut n);
    let m = (secs / 60) % 60;
    if m < 10 {
        push(b"0", &mut buf, &mut n);
    }
    push(fmt_u32(&mut num, m as u32).as_bytes(), &mut buf, &mut n);
    push(b":", &mut buf, &mut n);
    let sec = secs % 60;
    if sec < 10 {
        push(b"0", &mut buf, &mut n);
    }
    push(fmt_u32(&mut num, sec as u32).as_bytes(), &mut buf, &mut n);
    let label = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
    s.draw_text(x, by, label, COL_GREEN, s.scale);
}

/// Fatal-exception screen, drawn straight into the framebuffer from the
/// interrupt handler (bypasses the terminal grid on purpose).
pub(crate) fn fatal_screen(vector: u64, name: &str, error: u64, rip: u64, cr2: u64) {
    // Always draw to the real framebuffer, never a compose buffer.
    unsafe {
        *ptr::addr_of_mut!(DRAW_TARGET) = None;
    }
    if let Some(s) = gfx() {
        s.fill_rect(0, 0, s.width, s.height, 0x2A0A0A);
        let scale = s.scale;
        let x = 40 * scale;
        let mut y = 40 * scale;
        let line = |s: &Screen, y: u32, text: &str, color: u32| {
            s.draw_text(x, y, text, color, scale);
        };
        line(&s, y, "MuseOS kernel panic: fatal CPU exception", 0xFF5252);
        y += 14 * scale;
        line(&s, y, name, COL_WHITE);
        y += 14 * scale;
        let mut buf = [0u8; 96];
        let mut n = 0usize;
        let mut push = |bytes: &[u8]| {
            buf[n..n + bytes.len()].copy_from_slice(bytes);
            n += bytes.len();
        };
        let hex = |v: u64, out: &mut [u8; 18]| -> usize {
            out[0] = b'0';
            out[1] = b'x';
            for i in 0..16 {
                let d = ((v >> (60 - i * 4)) & 0xF) as u8;
                out[2 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            }
            18
        };
        let mut h = [0u8; 18];
        push(b"vector=");
        let mut num = [0u8; 16];
        push(fmt_u32(&mut num, vector as u32).as_bytes());
        push(b" error=");
        let l = hex(error, &mut h);
        push(&h[..l]);
        push(b" rip=");
        let l = hex(rip, &mut h);
        push(&h[..l]);
        push(b" cr2=");
        let l = hex(cr2, &mut h);
        push(&h[..l]);
        let text = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
        // Copy out: draw_text borrows buf while closure captured it.
        let mut owned = [0u8; 96];
        owned[..n].copy_from_slice(&buf[..n]);
        let text2 = unsafe { core::str::from_utf8_unchecked(&owned[..n]) };
        let _ = text;
        line(&s, y, text2, COL_YELLOW);
        y += 14 * scale;
        line(&s, y, "System halted. Boot log tail (also: dmesg / serial):", COL_WHITE);
        // Last boot-log lines (0.25.0): on real hardware this
        // screen may be the only diagnostic available.
        let mut log = [0u8; 4096];
        let n = kernel::boot_log_snapshot(&mut log);
        let text = &log[..n];
        // Collect line starts, draw the last ones that fit.
        let max_lines = ((s.height.saturating_sub(y + 14 * scale)) / (11 * scale)).max(1) as usize;
        let mut starts = [0usize; 64];
        let mut nstarts = 1usize; // starts[0] = 0
        for i in 0..n {
            if text[i] == b'\n' && i + 1 < n {
                if nstarts < starts.len() {
                    starts[nstarts] = i + 1;
                    nstarts += 1;
                } else {
                    starts.copy_within(1.., 0);
                    starts[starts.len() - 1] = i + 1;
                }
            }
        }
        let show = nstarts.min(max_lines);
        for k in 0..show {
            let st = starts[nstarts - show + k];
            let mut en = st;
            while en < n && text[en] != b'\n' && en - st < 110 {
                en += 1;
            }
            let mut line_buf = [0u8; 110];
            let mut m = 0usize;
            for &b in &text[st..en] {
                if (0x20..0x7F).contains(&b) {
                    line_buf[m] = b;
                    m += 1;
                }
            }
            y += 11 * scale;
            if let Ok(t) = core::str::from_utf8(&line_buf[..m]) {
                line(&s, y, t, COL_CYAN);
            }
        }
    }
}

/// Shell `dmesg`: print the boot log ring (0.25.0). On real
/// hardware without a serial port this is how the user reads
/// what the drivers found — and what to photograph for a bug
/// report (see docs/REAL-HARDWARE.md).
fn print_dmesg() {
    let mut log = [0u8; 16384];
    let n = kernel::boot_log_snapshot(&mut log);
    let mut start = 0usize;
    while start < n {
        let mut en = start;
        while en < n && log[en] != b'\n' {
            en += 1;
        }
        let mut buf = [0u8; 200];
        let mut m = 0usize;
        for &b in &log[start..en.min(start + 199)] {
            if (0x20..0x7F).contains(&b) {
                buf[m] = b;
                m += 1;
            }
        }
        if let Ok(t) = core::str::from_utf8(&buf[..m]) {
            print(t);
            print("\n");
        }
        start = en + 1;
    }
}

// ---------------------------------------------------------------------------
// Shell (input: PS/2 IRQ ring buffer only)
// ---------------------------------------------------------------------------

fn banner() {
    set_color(COL_CYAN);
    print("MuseOS 0.28.0 - a real Rust kernel (post-ExitBootServices)\n");
    set_color(COL_WHITE);
    print("Own GDT/IDT, ACPI MADT + Local APIC/IOAPIC, PS/2 keyboard IRQ, frame+heap.\n");
    print("SMP: ");
    print_u64(kernel::online_cpus() as u64);
    print(" CPU(s) online");
    print(if kernel::apic_mode() {
        " (APIC timer + IPI)"
    } else {
        " (PIC+PIT fallback)"
    });
    print(". Try 'cpu', 'smpdemo', then 'ps'.\n");
    print("Preemptive kernel threads: try 'spawn' then 'ps'.\n");
    print("Higher-half kernel + priority scheduling: try 'info', 'priodemo'.\n");
    print("Ring-3 user mode + syscalls: try 'user', 'userbad', 'userbusy'.\n");
    print("ELF loader + user heap: try 'elf' (hello.elf), 'elfbad'.\n");
    print("File syscalls + FAT write: try 'exec FILEDEMO.ELF', then 'ls'.\n");
    print("fork/exec/pipe + user shell: try 'sh', then 'seq 20 | count'.\n");
    print("Mouse: drag the title bar; taskbar buttons hide/show windows.\n");
    match storage::storage_info() {
        Some(d) => {
            print("Disk: ");
            print(d.driver);
            print(" '");
            print(&d.model);
            print("' ");
            print_u64(d.capacity_mib);
            print(" MiB, ");
            print(d.fat_name);
            print(" mounted. Try 'disks', 'ls', 'cat README.TXT'.\n");
        }
        None => print("Disk: none mounted (virtio-blk/AHCI/NVMe); ls/cat/exec/rm unavailable. Try 'disks'.\n"),
    }
    {
        if net::present() {
            // DHCP usually lands in well under a second; give it a
            // brief chance so the banner shows the real address.
            net::wait_configured(2000);
        }
        let n = net::info();
        if n.present {
            print("Network: ");
            print(n.driver);
            print(" ");
            print(&net::ip_str(n.ip));
            print(if n.configured {
                if n.dhcp_bound { " (DHCP)" } else { " (static fallback)" }
            } else {
                " (DHCP pending)"
            });
            print(" + IPv6 ");
            print(&net::ip6_str(n.ll));
            print(". Try 'net', 'ping 10.0.2.2', 'ping6 ");
            print(&net::ip6_str(n.ll));
            print("'.\n");
        } else {
            print("Network: none (no virtio-net/e1000e/r8169 NIC).\n");
        }
    }
    if let Some(s) = gfx() {
        print("Graphics: GOP framebuffer ");
        print_u32(s.width);
        print("x");
        print_u32(s.height);
        print(" ");
        print(match s.pixel_format {
            0 => "RGBX",
            1 => "BGRX",
            2 => "bitmask",
            _ => "unknown",
        });
        print(", stride ");
        print_u32(s.stride);
        print(" px\n");
    }
    let info = kernel::boot_info();
    print("RAM: ");
    print_u64(info.total_usable_bytes / (1024 * 1024));
    print(" MiB usable, ");
    print_u64(kernel::free_frames() as u64 * 4 / 1024);
    print(" MiB free frames. Type 'help'.\n\n");
}

fn print_help() {
    print("Commands:\n");
    print("  help            show this help\n");
    print("  about           about MuseOS\n");
    print("  version         print version\n");
    print("  info            graphics / kernel information\n");
    print("  mem             memory map + frame allocator stats\n");
    print("  dmesg           boot log (drivers found, warnings)\n");
    print("  cache           page cache + demand paging counters\n");
    print("  heap            heap stats + alloc demo (Vec/Box/String)\n");
    print("  uptime          ticks + uptime (APIC timer, PIT fallback)\n");
    print("  int3            trigger breakpoint exception (handler recovers)\n");
    print("  gfx             redraw the graphics desktop\n");
    print("  mouse           PS/2 mouse + window state\n");
    print("  usb             xHCI controller + USB device tree (alias: lsusb)\n");
    print("  disks           block devices (virtio/AHCI/NVMe/USB) + mounted volume\n");
    print("  time            CMOS RTC clock (UTC)\n");
    print("  echo <text>     print text back\n");
    print("  clear           clear the screen\n");
    print("  reboot          reboot (PS/2 controller reset)\n");
    print("  ps              list kernel tasks (state/cpu/nice/policy/ticks)\n");
    print("  priodemo        3 busy tasks on CPU0 at nice -5/0/+5, compare progress\n");
    print("  nice <n> <id>   set task <id> nice value (-20..19, see ps)\n");
    print("  cpu             per-CPU state (apic id, current task, ticks, IPIs)\n");
    print("  smpdemo         4 busy kernel tasks (parallel proof; watch cpu/ps)\n");
    print("  smpuser         4 busy ring-3 tasks (parallel user proof)\n");
    print("  smpfile         4 tasks write+verify own files concurrently\n");
    print("  spawn           start demo tasks (2 busy + 1 sleeper)\n");
    print("  kill <id>       kill a task by id (see ps)\n");
    print("  user            run ring-3 hello program (syscalls)\n");
    print("  userbad         ring-3 program reads kernel memory (killed)\n");
    print("  userbusy        ring-3 busy loop (preemption + kill test)\n");
    print("  elf             run embedded hello.elf (ELF loader + brk heap)\n");
    print("  elfbad          corrupt ELF rejection test (loader validation)\n");
    print("  ls [path]       list FAT disk directory (default /)\n");
    print("  cat <file>      print a file from the FAT disk\n");
    print("  exec <file> [args] run an ELF file from the FAT disk\n");
    print("  sh              userland shell (fork/exec/pipe, foreground)\n");
    print("  rm <file>       delete a file from the FAT disk\n");
    print("  mkdir <dir>     create a directory (8.3 name)\n");
    print("  sync            flush disk writes\n");
    print("  net             network interface / DHCP / IPv6 / counters\n");
    print("  netstat         socket table\n");
    print("  ping <host>     ICMP echo (4 packets)\n");
    print("  ping6 <addr>    ICMPv6 echo (4 packets)\n");
    print("  nslookup <name> DNS A + AAAA lookup\n");
    print("  httpget <host> [port] [path]  HTTP GET over TCP\n");
    print("  nettest         checksum / bad-packet drop self-tests\n");
    print("  r8169test       Realtek r8169 driver test (fake regs; QEMU has no model)\n");
    print("  shutdown        power off (ACPI/QEMU port, alias: halt)\n");
}

fn print_info() {
    match gfx() {
        Some(s) => {
            print("Display : GOP framebuffer (direct pixel access)\n");
            print("Mode    : ");
            print_u32(s.mode_number);
            print(" of ");
            print_u32(s.max_mode);
            print("\nResolution: ");
            print_u32(s.width);
            print(" x ");
            print_u32(s.height);
            print("\nStride  : ");
            print_u32(s.stride);
            print(" pixels/scanline\nFormat  : ");
            print(match s.pixel_format {
                0 => "PixelRedGreenBlueReserved8BitPerColor (RGBX)",
                1 => "PixelBlueGreenRedReserved8BitPerColor (BGRX)",
                2 => "PixelBitMask",
                _ => "unknown",
            });
            print("\nFB size : ");
            print_u32((s.fb_size / 1024) as u32);
            print(" KiB\nTerminal: ");
            print_u32(s.cols);
            print(" x ");
            print_u32(s.rows);
            print(" chars, 5x7 bitmap font, scale ");
            print_u32(s.scale);
            print("\n");
        }
        None => print("Display : none (GOP unavailable), serial console\n"),
    }
    print("Serial  : ");
    print(if kernel::serial_present() {
        "COM1 present (boot log mirrored; also 'dmesg')\n"
    } else {
        "no COM1 UART (boot log in memory only; try 'dmesg')\n"
    });
    print("Kernel  : Rust no_std, zero external crates, ExitBootServices done\n");
    print("CPU     : own GDT+TSS(IST1) per CPU, IDT exceptions, ");
    print_u64(kernel::online_cpus() as u64);
    print("/");
    print_u64(kernel::cpu_count() as u64);
    print(" CPUs online, ");
    print(if kernel::apic_mode() {
        if kernel::ioapic_mode() {
            "APIC timer 100Hz + IOAPIC IRQ routing, IPI resched/TLB\n"
        } else {
            "APIC timer 100Hz + IPI, keyboard/mouse on PIC\n"
        }
    } else {
        "PIC 32/40 + PIT 100Hz fallback (no MADT)\n"
    });
    if kernel::user_mode_ready() {
        print("User    : ring 3 + syscall/sysret, per-process page tables\n");
        print("ELF     : ELF64 loader (W^X validation) + brk/mmap user heap\n");
    } else {
        print("User    : unavailable (no syscall CPU or firmware page tables)\n");
    }
    let prot = kernel::protection();
    if prot.own_tables {
        print("Memory  : own page tables, W^X image, null page unmapped\n");
        let (high, image_base, direct_end, relocs) = kernel::address_layout();
        if high {
            print("Layout  : higher-half image at 0x");
            print_hex64(image_base);
            print(", direct map 0x");
            print_hex64(kernel::PHYS_OFFSET);
            print(" (+");
            print_u64(direct_end / (1024 * 1024 * 1024));
            print(" GiB phys), identity dropped, ");
            print_u64(relocs as u64);
            print(" relocations\n");
        } else {
            print("Layout  : identity-mapped image (higher-half transition unavailable)\n");
        }
        print("Protect :");
        for (on, name) in [
            (prot.nx, " NX"),
            (prot.wp, " WP"),
            (prot.smep, " SMEP"),
            (prot.smap, " SMAP"),
            (prot.umip, " UMIP"),
        ] {
            if on {
                print(name);
            }
        }
        print("\n");
    } else {
        print("Memory  : firmware page tables (no W^X) - see serial log\n");
    }
    print("Input   : PS/2 keyboard IRQ1 + mouse IRQ12 (no firmware console)\n");
    match storage::storage_info() {
        Some(d) => {
            print("Disk    : ");
            print(d.driver);
            print(" '");
            print(&d.model);
            print("' (polling), ");
            print_u64(d.capacity_mib);
            print(" MiB, ");
            print(d.fat_name);
            print(" read/write at LBA ");
            print_u64(d.part_lba);
            print(", ");
            print_u32(d.clusters);
            print(" clusters\n");
        }
        None => print("Disk    : none mounted (see 'disks')\n"),
    }
    let info = kernel::boot_info();
    print("ACPI    : RSDP at ");
    if info.rsdp == 0 {
        print("not found\n");
    } else {
        print("0x");
        // hex print
        let mut started = false;
        for i in (0..16).rev() {
            let d = ((info.rsdp >> (i * 4)) & 0xF) as u8;
            if d != 0 || started || i == 0 {
                started = true;
                let ch = [if d < 10 { b'0' + d } else { b'a' + d - 10 }];
                print(unsafe { core::str::from_utf8_unchecked(&ch) });
            }
        }
        print("\n");
    }
}

fn print_mem() {
    let info = kernel::boot_info();
    print("UEFI memory map: ");
    print_u32(info.region_count as u32);
    print(" regions\n");
    print("Total RAM   : ");
    print_u64(info.total_bytes / (1024 * 1024));
    print(" MiB\nUsable RAM  : ");
    print_u64(info.total_usable_bytes / (1024 * 1024));
    print(" MiB (EfiConventionalMemory)\n");
    print("Frames      : ");
    print_u64(kernel::free_frames() as u64);
    print(" free / ");
    print_u64(kernel::total_frames() as u64);
    print(" usable (4 KiB each)\n");
    print("Free memory : ");
    print_u64(kernel::free_frames() as u64 * 4 / 1024);
    print(" MiB\n");
    // Largest usable regions.
    print("Largest usable regions:\n");
    let mut shown = 0;
    let mut last_size = u64::MAX;
    while shown < 5 {
        let mut best: Option<&kernel::MemRegion> = None;
        for r in &info.regions[..info.region_count] {
            if r.ty == kernel::MEM_CONVENTIONAL && r.pages >= 256 && r.pages < last_size {
                if best.map_or(true, |b| r.pages > b.pages) {
                    best = Some(r);
                }
            }
        }
        match best {
            Some(r) => {
                print("  phys 0x");
                let mut started = false;
                for i in (0..16).rev() {
                    let d = ((r.phys >> (i * 4)) & 0xF) as u8;
                    if d != 0 || started || i == 0 {
                        started = true;
                        let ch = [if d < 10 { b'0' + d } else { b'a' + d - 10 }];
                        print(unsafe { core::str::from_utf8_unchecked(&ch) });
                    }
                }
                print("  ");
                print_u64(r.pages * 4 / 1024);
                print(" MiB\n");
                last_size = r.pages;
                shown += 1;
            }
            None => break,
        }
    }
    print_cache();
}

fn print_disks() {
    let disks = storage::disk_list();
    // Serial mirror (like print_usb) for headless checks.
    for d in disks.iter() {
        klog!(
            "[disks] driver={} model='{}' mib={} volume='{}' mounted={}",
            d.driver, d.model, d.capacity_mib, d.volume, d.mounted
        );
    }
    if disks.is_empty() {
        print("Disks: none found (virtio-blk/AHCI/NVMe/USB storage)\n");
        return;
    }
    for d in disks.iter() {
        print(d.driver);
        print(" '");
        print(&d.model);
        print("' ");
        print_u64(d.capacity_mib);
        print(" MiB, ");
        print(&d.volume);
        if d.mounted {
            print(" [mounted]");
        }
        print("\n");
    }
}

fn print_usb() {
    let u = usb::usb_info();
    // Serial mirror (like print_cache) so headless runs can
    // assert USB counters and topology without the framebuffer.
    let mut devs = 0u64;
    for d in u.devices.iter() {
        if d.active {
            devs += 1;
        }
    }
    klog!(
        "[usb] present={} running={} devices={} kbd_reports={} mouse_reports={} key_bytes={} events={} errors={} connects={} disconnects={}",
        u.present, u.running, devs, u.kbd_reports, u.mouse_reports,
        u.key_bytes, u.events, u.errors, u.connects, u.disconnects
    );
    for d in u.devices.iter() {
        if d.active {
            klog!(
                "[usb] dev slot={} kind={} depth={} root_port={} parent_port={} route={:#x} vid={:04x} pid={:04x} speed={} reports={} hub_ports={} capacity_mib={}",
                d.slot,
                match d.kind {
                    usb::USB_KIND_KEYBOARD => "keyboard",
                    usb::USB_KIND_MOUSE => "mouse",
                    usb::USB_KIND_HUB => "hub",
                    usb::USB_KIND_STORAGE => "storage",
                    usb::USB_KIND_OTHER | _ => "other",
                },
                d.depth, d.port, d.parent_port, d.route, d.vid, d.pid,
                d.speed, d.reports, d.hub_ports, d.capacity_mib
            );
        }
    }
    if !u.present {
        print("USB: no xHCI controller found (PS/2 input only)\n");
        return;
    }
    print("xHCI at PCI ");
    print_u32(u.bus as u32);
    print(":");
    print_u32(u.dev as u32);
    print(".");
    print_u32(u.func as u32);
    if u.running {
        print(", version ");
        print_u32((u.version >> 8) as u32);
        print(".");
        print_u32(((u.version >> 4) & 0xF) as u32);
        print(", ");
        print_u32(u.ports as u32);
        print(" ports, ");
        print_u32(u.slots as u32);
        print(" slots, polling (usbd)\n");
    } else {
        print(", not running (bring-up failed or pending)\n");
    }
    // Tree display: sort by (root port, route) so children
    // follow their hub, indented by depth.
    let mut order: [usize; 16] = [0; 16];
    let mut n = 0usize;
    for (i, d) in u.devices.iter().enumerate() {
        if d.active && n < order.len() {
            order[n] = i;
            n += 1;
        }
    }
    for i in 1..n {
        let mut j = i;
        while j > 0 {
            let a = &u.devices[order[j - 1]];
            let b = &u.devices[order[j]];
            if (a.port, a.route) <= (b.port, b.route) {
                break;
            }
            order.swap(j - 1, j);
            j -= 1;
        }
    }
    for &i in &order[..n] {
        let d = &u.devices[i];
        for _ in 0..d.depth {
            print("  ");
        }
        print("  ");
        if d.depth == 0 {
            print("root port ");
            print_u32(d.port as u32);
        } else {
            print("hub port ");
            print_u32(d.parent_port as u32);
        }
        print(" slot ");
        print_u32(d.slot as u32);
        print(": ");
        print(match d.kind {
            usb::USB_KIND_KEYBOARD => "keyboard",
            usb::USB_KIND_MOUSE => "mouse",
            usb::USB_KIND_HUB => "hub",
            usb::USB_KIND_STORAGE => "storage",
            _ => "device",
        });
        print(" ");
        print_hex64(d.vid as u64);
        print(":");
        print_hex64(d.pid as u64);
        print(" ");
        print(match d.speed {
            1 => "full",
            2 => "low",
            3 => "high",
            4 => "super",
            _ => "unknown",
        });
        print(" speed");
        if d.kind == usb::USB_KIND_HUB {
            print(", ");
            print_u32(d.hub_ports as u32);
            print(" downstream ports");
        }
        if d.kind == usb::USB_KIND_STORAGE {
            print(", ");
            print_u64(d.capacity_mib);
            print(" MiB");
        }
        if d.kind == usb::USB_KIND_KEYBOARD || d.kind == usb::USB_KIND_MOUSE {
            print(", reports ");
            print_u64(d.reports);
        }
        print("\n");
    }
    if n == 0 {
        print("  no USB devices enumerated\n");
    }
    print("  kbd reports ");
    print_u64(u.kbd_reports);
    print("  mouse reports ");
    print_u64(u.mouse_reports);
    print("  key bytes ");
    print_u64(u.key_bytes);
    print("\n  events ");
    print_u64(u.events);
    print("  errors ");
    print_u64(u.errors);
    print("  connects ");
    print_u64(u.connects);
    print("  disconnects ");
    print_u64(u.disconnects);
    print("\n");
}

fn print_cache() {
    let s = kernel::cache_stats();
    klog!(
        "[cache] entries={} dirty={} hits={} misses={} disk_reads={} evictions={} writebacks={} demand={} cow={} sigbus={}",
        s.entries, s.dirty, s.hits, s.misses, s.disk_reads,
        s.evictions, s.writebacks, s.demand_faults, s.cow_faults,
        s.sigbus_faults
    );
    print("Page cache: ");
    print_u64(s.entries as u64);
    print(" pages resident (");
    print_u64(s.dirty as u64);
    print(" dirty), cap 256\n");
    print("  hits ");
    print_u64(s.hits);
    print("  misses ");
    print_u64(s.misses);
    print("  disk reads ");
    print_u64(s.disk_reads);
    print("  evictions ");
    print_u64(s.evictions);
    print("  writebacks ");
    print_u64(s.writebacks);
    print("\n");
    print("Faults: demand ");
    print_u64(s.demand_faults);
    print("  cow ");
    print_u64(s.cow_faults);
    print("  sigbus ");
    print_u64(s.sigbus_faults);
    print("\n");
}

fn print_heap() {
    let (used_before, total) = kernel::heap_stats();
    print("Heap: ");
    print_u64(used_before as u64);
    print(" B used / ");
    print_u64(total as u64 / 1024);
    print(" KiB total (free-list allocator)\n");
    // alloc demo: Vec + Box + String on the kernel heap.
    let mut v: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for i in 1..=1000u64 {
        v.push(i);
    }
    let sum: u64 = v.iter().sum();
    let boxed = alloc::boxed::Box::new(0xC0FFEEu64);
    let mut s = alloc::string::String::from("alloc works: Vec(1000) sum=");
    // Append sum without format! machinery surprises (format works too).
    let mut num = [0u8; 24];
    let mut i = num.len();
    let mut x = sum;
    while x > 0 {
        i -= 1;
        num[i] = b'0' + (x % 10) as u8;
        x /= 10;
    }
    s.push_str(unsafe { core::str::from_utf8_unchecked(&num[i..]) });
    print(&s);
    print("\nBox value: 12648430 (0xC0FFEE)\n");
    let _ = *boxed;
    let (used_during, _) = kernel::heap_stats();
    print("Heap used during demo: ");
    print_u64(used_during as u64);
    print(" B\n");
    drop(v);
    drop(boxed);
    drop(s);
    let (used_after, _) = kernel::heap_stats();
    print("Heap used after free : ");
    print_u64(used_after as u64);
    print(" B\n");
}


// ---------------------------------------------------------------------------
// Scheduler demo tasks: two busy loops that never yield (only timer
// preemption can switch between them) and one sleeper that wakes 1x/sec.
// ---------------------------------------------------------------------------

fn demo_busy(_arg: u64) {
    let mut n: u64 = 0;
    loop {
        n = n.wrapping_add(1);
        if n % 2_000_000 == 0 {
            kernel::task_progress_inc();
        }
        core::hint::spin_loop();
    }
}

/// Like demo_busy but bumps progress 10x as often, so a 3-second
/// priodemo run produces counts fine enough to compare ratios.
fn demo_busy_fine(_arg: u64) {
    let mut n: u64 = 0;
    loop {
        n = n.wrapping_add(1);
        if n % 200_000 == 0 {
            kernel::task_progress_inc();
        }
        core::hint::spin_loop();
    }
}

fn demo_sleeper(_arg: u64) {
    loop {
        kernel::sleep_ms(1000);
        kernel::task_progress_inc();
        print("[sleeper] wake\n");
    }
}

fn print_ps() {
    use core::fmt::Write as _;
    let mut rows: [Option<kernel::TaskInfo>; kernel::MAX_TASKS] =
        [None; kernel::MAX_TASKS];
    kernel::task_snapshot(&mut rows);
    // Build the whole table first, then print once: other tasks (the
    // sleeper) cannot interleave lines into the middle of the table.
    let mut out = alloc::string::String::new();
    let _ = writeln!(out, " ID TGID PGID PPID NAME      RING STATE    CPU NI  POL   TICKS SWITCH PROGRESS STACK");
    for row in rows.iter().flatten() {
        let mut pol_buf = alloc::string::String::new();
        let pol = match row.policy {
            kernel::SCHED_FIFO => {
                use core::fmt::Write as _;
                let _ = write!(pol_buf, "FIFO{}", row.rt_prio);
                pol_buf.as_str()
            }
            kernel::SCHED_RR => {
                use core::fmt::Write as _;
                let _ = write!(pol_buf, "RR{}", row.rt_prio);
                pol_buf.as_str()
            }
            _ => "OTHER",
        };
        let _ = row.affinity; // shown via priodemo/nice, kept in snapshot
        let _ = writeln!(
            out,
            "  {} {:<4} {:<4} {:<4} {:<9} {:<4} {:<8} {:<3} {:<3} {:<5} {:<5} {:<6} {:<8} {}",
            row.id,
            row.tgid,
            row.pgid,
            row.parent,
            row.name,
            if row.user { 3 } else { 0 },
            row.state.name(),
            row.cpu,
            row.nice,
            pol,
            row.ticks_run,
            row.switches,
            row.progress,
            if row.stack_kib > 0 { "32K" } else { "-" }
        );
        if row.state == kernel::TaskState::Finished && row.user {
            let _ = writeln!(out, "    (user task exit_code={})", row.exit_code);
        }
    }
    let _ = writeln!(out, "total context switches: {}", kernel::total_switches());
    print(&out);
}

fn print_cpu() {
    use core::fmt::Write as _;
    let mut rows: [Option<kernel::CpuInfo>; kernel::MAX_CPUS] =
        [None; kernel::MAX_CPUS];
    let n = kernel::cpu_snapshot(&mut rows);
    let mut out = alloc::string::String::new();
    let _ = writeln!(
        out,
        "CPUs: {}/{} online, mode: {}",
        kernel::online_cpus(),
        n,
        if kernel::apic_mode() {
            if kernel::ioapic_mode() {
                "APIC timer + IOAPIC"
            } else {
                "APIC timer + IPI, PIC IRQs"
            }
        } else {
            "PIC+PIT fallback"
        }
    );
    let _ = writeln!(
        out,
        " CPU APIC ONLINE CURRENT      TICKS  SWITCH  RESCHED-IPI TLB-IPI"
    );
    for row in rows.iter().flatten() {
        let _ = writeln!(
            out,
            " {:<3} {:<4} {:<6} {:<3} {:<8} {:<6} {:<7} {:<11} {}",
            row.cpu,
            row.apic_id,
            if row.online { "yes" } else { "no" },
            row.current,
            row.current_name,
            row.ticks,
            row.switches,
            row.resched_ipis,
            row.tlb_ipis
        );
    }
    print(&out);
}

// SMP stress demos. smpdemo/smpuser spawn busy tasks that never
// yield: on a working SMP kernel they occupy different CPUs at the
// same time (see `cpu` TICKS and `ps` PROGRESS/CPU). smpfile has
// four kernel tasks concurrently write, sync and read back their
// own files plus print to the console, exercising the disk, heap
// and console locks from several CPUs at once.
static SMPFILE_PASS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
static SMPFILE_DONE: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

fn smpfile_worker(arg: u64) {
    use core::sync::atomic::Ordering;
    let names = ["SMP0.TXT", "SMP1.TXT", "SMP2.TXT", "SMP3.TXT"];
    let name = names[(arg as usize) % 4];
    // 8 KiB of a per-worker pattern, written in 512-byte chunks.
    let mut data = alloc::vec![0u8; 8192];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i as u64 + arg * 37) % 251) as u8;
    }
    let mut ok = true;
    for round in 0..2 {
        let flags = storage::OpenFlags {
            read: true,
            write: true,
            create: true,
            trunc: true,
            append: false,
            excl: false,
            nofollow: false,
        };
        match storage::fs_open(name, flags) {
            Ok(mut h) => {
                let mut off = 0u64;
                for chunk in data.chunks(512) {
                    match storage::fs_write(&mut h, off, chunk) {
                        Ok(n) if n == chunk.len() => off += n as u64,
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                    kernel::yield_now();
                }
            }
            Err(_) => ok = false,
        }
        if storage::fs_sync().is_err() {
            ok = false;
        }
        match storage::read_file(name, 16384) {
            Ok(back) => {
                if back.len() != data.len() || back[..] != data[..] {
                    ok = false;
                }
            }
            Err(_) => ok = false,
        }
        // One print() per line: concurrent workers' lines stay whole.
        use core::fmt::Write as _;
        let mut line = alloc::string::String::new();
        let _ = writeln!(
            line,
            "[smpfile] worker {} round {} {}",
            arg,
            round,
            if ok { "ok" } else { "MISMATCH" }
        );
        print(&line);
        kernel::task_progress_inc();
    }
    if ok {
        SMPFILE_PASS.fetch_add(1, Ordering::SeqCst);
    }
    SMPFILE_DONE.fetch_add(1, Ordering::SeqCst);
}

fn print_fs_error(cmd: &str, why: &str) {
    set_color(COL_YELLOW);
    print(cmd);
    print(": ");
    print(why);
    print("\n");
    set_color(COL_WHITE);
}

fn cmd_ls(path: &str) {
    let path = if path.is_empty() { "/" } else { path };
    match storage::list_dir(path) {
        Ok(entries) => {
            if entries.is_empty() {
                print("(empty directory)\n");
            }
            for e in &entries {
                if e.is_symlink {
                    set_color(COL_YELLOW);
                    print(&e.name);
                    print(" -> ");
                    let full = if path == "/" {
                        alloc::format!("/{}", e.name)
                    } else {
                        alloc::format!("{}/{}", path.trim_end_matches('/'), e.name)
                    };
                    match storage::fs_readlink(&full) {
                        Ok(t) => print(&t),
                        Err(_) => print("(bad link)"),
                    }
                    print("\n");
                    set_color(COL_WHITE);
                } else if e.is_dir {
                    set_color(COL_CYAN);
                    print(&e.name);
                    print("/\n");
                    set_color(COL_WHITE);
                } else {
                    print(&e.name);
                    print("  ");
                    print_u32(e.size);
                    print(" bytes\n");
                }
            }
        }
        Err(why) => print_fs_error("ls", why),
    }
}

fn cmd_cat(path: &str) {
    if path.is_empty() {
        print("usage: cat <file>\n");
        return;
    }
    match storage::read_file(path, 256 * 1024) {
        Ok(data) => {
            // Print printable ASCII + newline/tab; mark the rest.
            let mut out = alloc::string::String::new();
            for &b in &data {
                match b {
                    b'\n' | b'\t' | 0x20..=0x7E => out.push(b as char),
                    b'\r' => {}
                    _ => out.push('.'),
                }
            }
            print(&out);
            if !out.ends_with('\n') {
                print("\n");
            }
        }
        Err(why) => print_fs_error("cat", why),
    }
}

fn cmd_exec(arg: &str) {
    let mut parts = arg.split_whitespace();
    let path = match parts.next() {
        Some(p) => p,
        None => {
            print("usage: exec <file> [args...]\n");
            return;
        }
    };
    let args: alloc::vec::Vec<&str> = parts.collect();
    match kernel::exec_file(path, &args) {
        Ok(id) => {
            print("exec ");
            print(path);
            print(" -> ring-3 task ");
            print_u64(id as u64);
            print("\n");
        }
        Err(why) => print_fs_error("exec", why),
    }
}


fn cmd_net() {
    use core::fmt::Write as _;
    let n = net::info();
    let mut out = alloc::string::String::new();
    if !n.present {
        print("net: no supported NIC (virtio-net/e1000e/r8169; network disabled)\n");
        return;
    }
    let _ = writeln!(
        out,
        "{} mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link {} {}Mb/s",
        n.driver,
        n.mac[0], n.mac[1], n.mac[2], n.mac[3], n.mac[4], n.mac[5],
        if n.link_up { "up" } else { "down" },
        n.link_mbps
    );
    if n.configured {
        let _ = writeln!(
            out,
            "ip {} mask {} gw {} dns {} ({})",
            net::ip_str(n.ip),
            net::ip_str(n.mask),
            net::ip_str(n.gateway),
            net::ip_str(n.dns),
            if n.dhcp_bound { "DHCP" } else { "static fallback" }
        );
    } else {
        let _ = writeln!(out, "ip: not configured yet (DHCP in progress)");
    }
    let _ = writeln!(
        out,
        "ipv6 link-local {} ({})",
        net::ip6_str(n.ll),
        n.ll_state
    );
    match n.global {
        Some(g) => {
            let _ = writeln!(
                out,
                "ipv6 global {} ({}) prefix {}/{} router {} dns {}",
                net::ip6_str(g),
                n.global_state,
                net::ip6_str(n.prefix),
                n.prefix_len,
                n.router.map(net::ip6_str).unwrap_or_else(|| "-".into()),
                n.ra_dns.map(net::ip6_str).unwrap_or_else(|| "-".into())
            );
        }
        None => {
            let _ = writeln!(
                out,
                "ipv6 global: none yet (SLAAC/DHCPv6) router {} dns {}",
                n.router.map(net::ip6_str).unwrap_or_else(|| "-".into()),
                n.ra_dns.map(net::ip6_str).unwrap_or_else(|| "-".into())
            );
        }
    }
    let _ = writeln!(
        out,
        "frames rx {} tx {} dropped {} bad-checksum {}",
        n.rx_frames, n.tx_frames, n.rx_dropped, n.bad_csum
    );
    print(&out);
    klog!(
        "[net] {} ip {} ipv6 ll {} global {} router {}",
        n.driver,
        net::ip_str(n.ip),
        net::ip6_str(n.ll),
        n.global.map(net::ip6_str).unwrap_or_else(|| "-".into()),
        n.router.map(net::ip6_str).unwrap_or_else(|| "-".into())
    );
}

fn cmd_netstat() {
    use core::fmt::Write as _;
    let rows = net::socket_table();
    if rows.is_empty() {
        print("netstat: no sockets\n");
        return;
    }
    let mut out = alloc::string::String::new();
    let _ = writeln!(out, " ID PROTO STATE        LOCAL                REMOTE");
    fn fmt_addr(addr: net::IpAddr, port: u16) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut s = alloc::string::String::new();
        match addr {
            net::IpAddr::V6(_) => {
                let _ = write!(s, "[{}]:{}", net::ipaddr_str(addr), port);
            }
            net::IpAddr::V4(_) => {
                let _ = write!(s, "{}:{}", net::ipaddr_str(addr), port);
            }
        }
        s
    }
    for (id, proto, state, local, remote) in rows {
        let _ = writeln!(
            out,
            " {:<3} {:<5} {:<12} {}  {}",
            id,
            proto,
            state,
            fmt_addr(local.0, local.1),
            fmt_addr(remote.0, remote.1)
        );
    }
    print(&out);
}

fn resolve_host(arg: &str) -> Option<net::Ip> {
    if let Some(ip) = net::parse_ip(arg) {
        return Some(ip);
    }
    match net::dns_resolve(arg) {
        Ok(ip) => {
            print(arg);
            print(" -> ");
            print(&net::ip_str(ip));
            print("\n");
            Some(ip)
        }
        Err(why) => {
            print("dns: ");
            print(arg);
            print(": ");
            print(why);
            print("\n");
            None
        }
    }
}

fn cmd_ping6(arg: &str) {
    let host = arg.split_whitespace().next().unwrap_or("");
    if host.is_empty() {
        print("usage: ping6 <ipv6-address|host>\n");
        return;
    }
    let ip = match net::parse_ip6(host) {
        Some(ip) => ip,
        None => match net::dns_resolve6(host) {
            Ok(ip) => {
                print(host);
                print(" -> ");
                print(&net::ip6_str(ip));
                print("\n");
                ip
            }
            Err(why) => {
                print("dns: ");
                print(host);
                print(": ");
                print(why);
                print("\n");
                return;
            }
        },
    };
    let mut ok = 0;
    for seq in 1..=4 {
        print("ping6 ");
        print(&net::ip6_str(ip));
        print(" seq=");
        print_u64(seq);
        match net::ping6(ip, 2000) {
            Ok(ms) => {
                ok += 1;
                print(" reply time=");
                print_u64(ms);
                print("ms\n");
            }
            Err(why) => {
                print(" ");
                print(why);
                print("\n");
            }
        }
        if seq < 4 {
            kernel::sleep_ms(200);
        }
    }
    print("ping6: ");
    print_u64(ok);
    print("/4 replies\n");
    klog!("[ping6] {} {}/4 replies", net::ip6_str(ip), ok);
}

fn cmd_ping(arg: &str) {
    let host = arg.split_whitespace().next().unwrap_or("");
    if host.is_empty() {
        print("usage: ping <host|ip>\n");
        return;
    }
    if host.contains(':') {
        cmd_ping6(arg);
        return;
    }
    let ip = match resolve_host(host) {
        Some(ip) => ip,
        None => return,
    };
    let mut ok = 0;
    for seq in 1..=4 {
        print("ping ");
        print(&net::ip_str(ip));
        print(" seq=");
        print_u64(seq);
        match net::ping(ip, 2000) {
            Ok(ms) => {
                ok += 1;
                print(" reply time=");
                print_u64(ms);
                print("ms\n");
            }
            Err(why) => {
                print(" ");
                print(why);
                print("\n");
            }
        }
        if seq < 4 {
            kernel::sleep_ms(200);
        }
    }
    print("ping: ");
    print_u64(ok);
    print("/4 replies\n");
    klog!("[ping] {} {}/4 replies", net::ip_str(ip), ok);
}

fn cmd_nslookup(arg: &str) {
    let name = arg.split_whitespace().next().unwrap_or("");
    if name.is_empty() {
        print("usage: nslookup <name>\n");
        return;
    }
    let _ = resolve_host(name);
    match net::dns_resolve6(name) {
        Ok(ip) => {
            print(name);
            print(" AAAA -> ");
            print(&net::ip6_str(ip));
            print("\n");
            klog!("[dns] {} AAAA {}", name, net::ip6_str(ip));
        }
        Err(why) => {
            print("dns AAAA: ");
            print(name);
            print(": ");
            print(why);
            print("\n");
        }
    }
}

fn cmd_httpget(arg: &str) {
    let mut parts = arg.split_whitespace();
    let host = match parts.next() {
        Some(h) => h,
        None => {
            print("usage: httpget <host> [port] [path]\n");
            return;
        }
    };
    let mut port: u16 = 80;
    let mut path = "/";
    for part in parts {
        if part.starts_with('/') {
            path = part;
        } else if let Ok(p) = part.parse::<u16>() {
            port = p;
        }
    }
    let ip = match resolve_host(host) {
        Some(ip) => ip,
        None => return,
    };
    print("GET http://");
    print(host);
    print(":");
    print_u64(port as u64);
    print(path);
    print(" ...\n");
    match net::http_get(ip, port, host, path) {
        Ok((first_line, total, _preview)) => {
            set_color(COL_GREEN);
            print(&first_line);
            print("\n");
            set_color(COL_WHITE);
            print("httpget: ");
            print_u64(total as u64);
            print(" bytes received\n");
        }
        Err(why) => {
            set_color(COL_YELLOW);
            print("httpget failed: ");
            print(why);
            print("\n");
            set_color(COL_WHITE);
        }
    }
}

fn run_command(line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    let (cmd, arg) = match line.find(' ') {
        Some(i) => (&line[..i], line[i + 1..].trim_start()),
        None => (line, ""),
    };

    match cmd {
        "help" => print_help(),
        "about" => {
            print("MuseOS is a minimal operating system written in Rust.\n");
            print("UEFI loads it, then it exits boot services and runs as\n");
            print("a real kernel: own GDT/IDT, timer + keyboard IRQs,\n");
            print("frame/heap allocators, GOP framebuffer desktop.\n");
        }
        "version" => print("MuseOS 0.28.0 (x86_64 kernel, Rust no_std, zero crates)\n"),
        "info" | "sysinfo" => print_info(),
        "dmesg" => print_dmesg(),
        "mem" => print_mem(),
        "cache" => print_cache(),
        "usb" | "lsusb" => print_usb(),
        "disks" => print_disks(),
        "heap" => print_heap(),
        "uptime" => {
            let t = kernel::ticks();
            print("ticks: ");
            print_u64(t);
            print(" @100Hz, uptime ");
            print_u64(t / 100);
            print(".");
            print_pad2((t % 100) as u32);
            print(" s\n");
        }
        "int3" => {
            print("Triggering int3 breakpoint...\n");
            unsafe { core::arch::asm!("int3", options(nomem, nostack)) };
            if kernel::take_breakpoint_hit() {
                set_color(COL_GREEN);
                print("Breakpoint handler ran and returned. Kernel alive.\n");
                set_color(COL_WHITE);
            } else {
                print("Breakpoint returned (flag not set?).\n");
            }
        }
        "gfx" => match gfx() {
            Some(s) => {
                with_console_lock(|| draw_scene(&s));
                print("Desktop redrawn by kernel into GOP framebuffer.\n");
            }
            None => print("GOP graphics unavailable.\n"),
        },
        "mouse" => {
            let (present, wheel, packets, buttons, wheel_total) = kernel::mouse_state();
            let usb_mouse = usb::usb_info().mouse_reports;
            // Serial mirror (like cache/usb) for headless checks.
            klog!(
                "[mouse] ps2={} packets={} usb_reports={} cursor=({}, {}) window=({}, {}) buttons={} wheel_total={}",
                present, packets, usb_mouse, gui().cur_x, gui().cur_y,
                gui().win_x, gui().win_y, buttons, wheel_total
            );
            if present {
                print("PS/2 mouse: present (IRQ12");
                if wheel {
                    print(", IntelliMouse wheel");
                }
                print("), packets ");
                print_u64(packets);
                print("\n");
            } else if usb_mouse > 0 {
                print("PS/2 mouse: not detected; USB mouse reports ");
                print_u64(usb_mouse);
                print("\n");
            } else {
                print("PS/2 mouse: not detected (keyboard-only shell)\n");
            }
            if present || usb_mouse > 0 {
                print("  cursor x=");
                print_u32(gui().cur_x.max(0) as u32);
                print(" y=");
                print_u32(gui().cur_y.max(0) as u32);
                print(" buttons=");
                print(if buttons & 1 != 0 { "L" } else { "-" });
                print(if buttons & 2 != 0 { "R" } else { "-" });
                print(if buttons & 4 != 0 { "M" } else { "-" });
                print(" wheel_total=");
                if wheel_total < 0 {
                    print("-");
                    print_u64((-wheel_total) as u64);
                } else {
                    print_u64(wheel_total as u64);
                }
                print("\n  shell window x=");
                print_u32(gui().win_x.max(0) as u32);
                print(" y=");
                print_u32(gui().win_y.max(0) as u32);
                print(if gui().shell_visible { " visible" } else { " hidden" });
                print(if gui().about_open { ", about open\n" } else { ", about closed\n" });
            }
        }
        "echo" => {
            print(arg);
            print("\n");
        }
        "clear" => {
            clear_screen();
            banner();
        }
        "time" => {
            let (y, mo, d, h, mi, sec) = kernel::rtc_time();
            print_u32(y);
            print("-");
            print_pad2(mo);
            print("-");
            print_pad2(d);
            print(" ");
            print_pad2(h);
            print(":");
            print_pad2(mi);
            print(":");
            print_pad2(sec);
            print(" UTC (CMOS RTC)\n");
        }
        "ps" => print_ps(),
        "cpu" | "smp" => print_cpu(),
        "smpdemo" => {
            let names = ["smp-a", "smp-b", "smp-c", "smp-d"];
            let mut ids = [0usize; 4];
            let mut all = true;
            for (i, name) in names.iter().enumerate() {
                match kernel::spawn(name, demo_busy, (i + 1) as u64) {
                    Some(id) => ids[i] = id,
                    None => all = false,
                }
            }
            if all {
                print("spawned 4 busy kernel tasks ");
                for id in ids {
                    print_u64(id as u64);
                    print(" ");
                }
                print("\nthey never yield; run 'cpu' twice: every CPU's TICKS advance,\n");
                print("and 'ps' shows them on different CPUs with PROGRESS rising.\n");
            } else {
                print("smpdemo spawn failed (task table full?)\n");
            }
        }
        "smpuser" => {
            let mut n = 0;
            for _ in 0..4 {
                if kernel::spawn_user_busy().is_some() {
                    n += 1;
                }
            }
            print("spawned ");
            print_u64(n);
            print(" busy ring-3 tasks; watch 'cpu'/'ps' (kill <id> stops one)\n");
        }
        "smpfile" => {
            use core::sync::atomic::Ordering;
            SMPFILE_PASS.store(0, Ordering::SeqCst);
            SMPFILE_DONE.store(0, Ordering::SeqCst);
            let names = ["smpfile0", "smpfile1", "smpfile2", "smpfile3"];
            let mut spawned: u32 = 0;
            for (i, name) in names.iter().enumerate() {
                if kernel::spawn(name, smpfile_worker, i as u64).is_some() {
                    spawned += 1;
                }
            }
            print("spawned ");
            print_u64(spawned as u64);
            print(" smpfile workers (concurrent write+verify, 2 rounds each)\n");
            // Wait in the foreground so the verdict prints here.
            let deadline = kernel::ticks() + 3000;
            while SMPFILE_DONE.load(Ordering::SeqCst) < spawned
                && kernel::ticks() < deadline
            {
                kernel::sleep_ms(50);
            }
            print("smpfile: ");
            print_u64(SMPFILE_PASS.load(Ordering::SeqCst) as u64);
            print("/");
            print_u64(spawned as u64);
            print(" workers PASS\n");
        }
        "spawn" | "demo" => {
            let a = kernel::spawn("alpha", demo_busy, 1);
            let b = kernel::spawn("beta", demo_busy, 2);
            let c = kernel::spawn("sleeper", demo_sleeper, 3);
            match (a, b, c) {
                (Some(a), Some(b), Some(c)) => {
                    print("spawned alpha=");
                    print_u64(a as u64);
                    print(" beta=");
                    print_u64(b as u64);
                    print(" sleeper=");
                    print_u64(c as u64);
                    print("\nalpha/beta busy-loop without yielding; timer preempts them.\n");
                    print("run 'ps' a few times: both PROGRESS counters advance.\n");
                }
                _ => print("spawn failed (task table full?)\n"),
            }
        }
        "priodemo" => {
            // Three busy tasks pinned to CPU0 at nice -5/0/+5:
            // progress should split roughly 9:3:1 (CFS weights
            // 3121:1024:335). Foreground wait so the verdict
            // prints here; tasks are killed afterwards.
            let names = ["prio-hi", "prio-mid", "prio-lo"];
            let nices = [-5i32, 0, 5];
            let mut ids = [0usize; 3];
            let mut all = true;
            for (i, name) in names.iter().enumerate() {
                match kernel::spawn(name, demo_busy_fine, (i + 1) as u64) {
                    Some(id) => {
                        ids[i] = id;
                        kernel::set_task_nice(id, nices[i]);
                        kernel::set_task_affinity(id, 1); // CPU0 only
                    }
                    None => all = false,
                }
            }
            if all {
                print("priodemo: 3 busy tasks pinned to CPU0, nice -5/0/+5, 3s...\n");
                kernel::sleep_ms(3000);
                let mut rows: [Option<kernel::TaskInfo>; kernel::MAX_TASKS] =
                    [None; kernel::MAX_TASKS];
                kernel::task_snapshot(&mut rows);
                for (i, id) in ids.iter().enumerate() {
                    let prog = rows[*id].map(|r| r.progress).unwrap_or(0);
                    print("  ");
                    print(names[i]);
                    print(" nice ");
                    if nices[i] < 0 {
                        print("-");
                        print_u64((-nices[i]) as u64);
                    } else {
                        print_u64(nices[i] as u64);
                    }
                    print(" progress ");
                    print_u64(prog);
                    print("\n");
                    kernel::kill(*id);
                }
                print("expected roughly 9:3:1 (weights 3121:1024:335)\n");
            } else {
                print("priodemo spawn failed (task table full?)\n");
            }
        }
        "nice" => {
            // nice <n> <id>
            let mut parts = arg.split_whitespace();
            let n = parts.next().and_then(|p| p.parse::<i32>().ok());
            let id = parts.next().and_then(|p| p.parse::<usize>().ok());
            match (n, id) {
                (Some(n), Some(id)) if kernel::set_task_nice(id, n) => {
                    print("task ");
                    print_u64(id as u64);
                    print(" nice set (clamped -20..19); see ps\n");
                }
                _ => print("usage: nice <n> <id>  (n = -20..19)\n"),
            }
        }
        "kill" => {
            let mut id: usize = 0;
            let mut ok = !arg.is_empty();
            for ch in arg.bytes() {
                if ch.is_ascii_digit() {
                    id = id * 10 + (ch - b'0') as usize;
                } else {
                    ok = false;
                }
            }
            if ok && kernel::kill(id) {
                print("killed task ");
                print_u64(id as u64);
                print("\n");
            } else {
                print("kill failed (usage: kill <id>, shell/idle protected)\n");
            }
        }
        "user" => match kernel::spawn_user_hello() {
            Some(id) => {
                print("spawned ring-3 hello task ");
                print_u64(id as u64);
                print(" (write/getpid/uptime/sleep/exit syscalls)\n");
            }
            None => print("user spawn failed (user mode unavailable?)\n"),
        },
        "userbad" => match kernel::spawn_user_bad() {
            Some(id) => {
                print("spawned ring-3 bad task ");
                print_u64(id as u64);
                print(" - it will fault reading kernel memory\n");
            }
            None => print("userbad spawn failed (user mode unavailable?)\n"),
        },
        "userbusy" => match kernel::spawn_user_busy() {
            Some(id) => {
                print("spawned ring-3 busy task ");
                print_u64(id as u64);
                print(" - never yields; watch ps PROGRESS, kill it\n");
            }
            None => print("userbusy spawn failed (user mode unavailable?)\n"),
        },
        "elf" => match kernel::spawn_user_elf() {
            Ok(id) => {
                print("spawned ELF hello task ");
                print_u64(id as u64);
                print(" (ring 3, brk heap + mmap demo)\n");
            }
            Err(why) => {
                set_color(COL_YELLOW);
                print("elf load failed: ");
                print(why);
                print("\n");
                set_color(COL_WHITE);
            }
        },
        "elfbad" => {
            let reasons = kernel::elf_reject_demo();
            print("corrupt ELF tests (all must be rejected):\n");
            for (label, why) in [
                ("truncated", reasons[0]),
                ("bad magic", reasons[1]),
                ("W+X segment", reasons[2]),
            ] {
                print("  ");
                print(label);
                print(" -> rejected: ");
                print(why);
                print("\n");
            }
        }
        "sh" => match kernel::spawn_user_sh() {
            Ok(id) => {
                print("user shell task ");
                print_u64(id as u64);
                print(" (foreground; 'exit' returns here)\n");
                // Foreground: the kernel shell must not compete
                // with sh for tty0 input, so sleep until sh exits
                // instead of reading lines. The tty0 line
                // discipline sends Ctrl-C/Z/\ to the foreground
                // group; sh moves it to its jobs itself.
                kernel::set_fg_pgid(id);
                loop {
                    match kernel::task_exit_code(id) {
                        Some(code) => {
                            kernel::set_fg_pgid(0);
                            print("[kernel] sh exited with code ");
                            if code < 0 {
                                print("-");
                                print_u64((-code) as u64);
                            } else {
                                print_u64(code as u64);
                            }
                            print("\n");
                            break;
                        }
                        None => kernel::sleep_ms(50),
                    }
                }
            }
            Err(why) => {
                set_color(COL_YELLOW);
                print("sh load failed: ");
                print(why);
                print("\n");
                set_color(COL_WHITE);
            }
        },
        "ls" | "dir" => cmd_ls(arg),
        "cat" => cmd_cat(arg),
        "exec" => cmd_exec(arg),
        "rm" | "del" => {
            if arg.is_empty() {
                print("usage: rm <file>\n");
            } else {
                match storage::remove_file(arg) {
                    Ok(()) => {
                        print("removed ");
                        print(arg);
                        print("\n");
                    }
                    Err(why) => print_fs_error("rm", why),
                }
            }
        }
        "mkdir" => {
            if arg.is_empty() {
                print("usage: mkdir <dir>\n");
            } else {
                match storage::make_dir(arg) {
                    Ok(()) => {
                        print("created ");
                        print(arg);
                        print("/\n");
                    }
                    Err(why) => print_fs_error("mkdir", why),
                }
            }
        }
        "sync" => match storage::sync_disk() {
            Ok(()) => print("disk flushed.\n"),
            Err(why) => print_fs_error("sync", why),
        },
        "net" => cmd_net(),
        "netstat" => cmd_netstat(),
        "ping" => cmd_ping(arg),
        "ping6" => cmd_ping6(arg),
        "nslookup" => cmd_nslookup(arg),
        "httpget" => cmd_httpget(arg),
        "nettest" => {
            for line in net::nettest() {
                print(&line);
                print("\n");
            }
        }
        "r8169test" => {
            for line in net::r8169test() {
                print(&line);
                print("\n");
            }
        }
        "reboot" => {
            print("Rebooting...\n");
            kernel::reboot();
        }
        "shutdown" | "halt" | "poweroff" => {
            print("Shutting down...\n");
            kernel::shutdown();
        }
        _ => {
            set_color(COL_YELLOW);
            print("unknown command: ");
            print(cmd);
            print("  (try 'help')\n");
            set_color(COL_WHITE);
        }
    }
}

// ---------------------------------------------------------------------------
// Loader phase: GOP + RSDP + memory map, then ExitBootServices
// ---------------------------------------------------------------------------

/// 256 KiB (0.25.0): real firmware maps with hundreds of
/// descriptors overflowed the old 64 KiB buffer, and
/// GetMemoryMap then fails with BUFFER_TOO_SMALL at boot.
static mut MEMMAP_BUF: [u8; 262144] = [0; 262144];

fn find_rsdp(st: *mut SystemTable) -> u64 {
    unsafe {
        // Bound the walk (0.25.0): a corrupt/absurd entry count
        // must not run off into unmapped memory before we even
        // exit boot services.
        let n = (*st).number_of_table_entries.min(1024);
        let tables = (*st).configuration_table;
        if tables.is_null() {
            return 0;
        }
        let mut fallback = 0u64;
        for i in 0..n {
            let t = &*tables.add(i);
            if t.guid == ACPI20_GUID {
                return t.table as u64;
            }
            if t.guid == ACPI10_GUID {
                fallback = t.table as u64;
            }
        }
        fallback
    }
}

/// Fetch memory map and exit boot services, retrying with a fresh map
/// key as the spec requires. Interrupts are off from here on; nothing
/// may allocate or call boot services between GetMemoryMap and exit.
fn exit_boot_services(
    image_handle: *mut c_void,
    st: *mut SystemTable,
) -> (kernel::BootInfo, usize) {
    if st.is_null() {
        kernel::serial_write_str("[loader] SystemTable is null, halting\n");
        loop {
            kernel::hlt();
        }
    }
    let bs = unsafe { (*st).boot_services };
    if bs.is_null() {
        kernel::serial_write_str("[loader] BootServices is null, halting\n");
        loop {
            kernel::hlt();
        }
    }
    // Disable the firmware watchdog so it cannot reset us later.
    unsafe {
        let _ = ((*bs).set_watchdog_timer)(0, 0, 0, ptr::null());
    }
    const MAX_EBS_RETRIES: usize = 8;
    for _ in 0..MAX_EBS_RETRIES {
        let mut size: usize = 262144;
        let mut map_key: usize = 0;
        let mut desc_size: usize = 0;
        let mut desc_version: u32 = 0;
        let status = unsafe {
            ((*bs).get_memory_map)(
                &mut size,
                ptr::addr_of_mut!(MEMMAP_BUF) as *mut u8,
                &mut map_key,
                &mut desc_size,
                &mut desc_version,
            )
        };
        if status != EFI_SUCCESS || desc_size < 40 || size < desc_size {
            // Cannot proceed safely; log and halt.
            kernel::serial_write_str("[loader] GetMemoryMap failed or invalid descriptor size, halting\n");
            loop {
                kernel::hlt();
            }
        }
        let status = unsafe { ((*bs).exit_boot_services)(image_handle, map_key) };
        if status == EFI_SUCCESS {
            kernel::cli();
            // Parse the map we just exited with.
            let mut info = kernel::BootInfo {
                regions: [kernel::MemRegion { ty: 0, phys: 0, pages: 0 };
                    kernel::MAX_REGIONS],
                region_count: 0,
                total_usable_bytes: 0,
                total_bytes: 0,
                rsdp: 0, // filled by caller before exit via global below
                max_phys_end: 0,
                fb_base: 0, // filled by caller
                fb_size: 0,
            };
            let mut dropped_regions = 0usize;
            let count = size / desc_size;
            for i in 0..count {
                let base = unsafe {
                    (ptr::addr_of!(MEMMAP_BUF) as *const u8).add(i * desc_size)
                };
                let ty = unsafe { ptr::read_unaligned(base as *const u32) };
                let phys = unsafe { ptr::read_unaligned(base.add(8) as *const u64) };
                let pages = unsafe { ptr::read_unaligned(base.add(24) as *const u64) };
                let bytes = pages.checked_mul(4096);
                // Track highest RAM-like physical address across all descriptors
                // so paging maps every RAM region even if MAX_REGIONS is exceeded.
                if (1..=10).contains(&ty) || ty == 14 {
                    if let Some(end) = bytes.and_then(|b| phys.checked_add(b)) {
                        info.max_phys_end = info.max_phys_end.max(end);
                    }
                }
                if info.region_count < kernel::MAX_REGIONS {
                    info.regions[info.region_count] = kernel::MemRegion { ty, phys, pages };
                    info.region_count += 1;
                    if let Some(b) = bytes {
                        if (1..=10).contains(&ty) || ty == 14 {
                            info.total_bytes = info.total_bytes.saturating_add(b);
                        }
                        if ty == kernel::MEM_CONVENTIONAL {
                            info.total_usable_bytes = info.total_usable_bytes.saturating_add(b);
                        }
                    }
                } else {
                    dropped_regions += 1;
                }
            }
            return (info, dropped_regions);
        }
        // Map key stale: retry with a fresh map (bounded by MAX_EBS_RETRIES).
    }
    kernel::serial_write_str("[loader] ExitBootServices exceeded retry limit, halting\n");
    loop {
        kernel::hlt();
    }
}

static mut SAVED_RSDP: u64 = 0;

#[no_mangle]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, st: *mut SystemTable) -> EfiStatus {
    kernel::serial_init();
    klog!("[loader] MuseOS 0.28.0 loader starting (UEFI phase)");

    // GOP first (mode set must happen before ExitBootServices).
    let screen = init_graphics(st);
    match screen {
        Some(scr) => {
            klog!(
                "[loader] GOP framebuffer {}x{} format={} stride={}",
                scr.width, scr.height, scr.pixel_format, scr.stride
            );
            unsafe {
                let term = &mut *ptr::addr_of_mut!(TERM);
                term.cols = scr.cols as usize;
                term.rows = scr.rows as usize;
                *ptr::addr_of_mut!(GFX) = Some(scr);
            }
        }
        None => klog!("[loader] WARNING: GOP unavailable, serial-only shell"),
    }

    // Early screen progress (0.25.0): on real hardware there is
    // usually no serial port, so paint each loader stage; if
    // boot hangs, the last line on screen says where.
    if let Some(scr) = gfx() {
        scr.fill_rect(0, 0, scr.width, scr.height, 0x0A0F1E);
        scr.draw_text(24, 24, "MuseOS 0.28.0 loader", COL_CYAN, scr.scale);
        scr.draw_text(24, 24 + 14 * scr.scale, "GOP ok, locating ACPI RSDP...", COL_WHITE, scr.scale);
    }
    let rsdp = find_rsdp(st);
    unsafe {
        *ptr::addr_of_mut!(SAVED_RSDP) = rsdp;
    }
    klog!("[loader] ACPI RSDP at {:#x}", rsdp);
    if let Some(scr) = gfx() {
        scr.draw_text(24, 24 + 28 * scr.scale, "Exiting boot services, starting kernel...", COL_WHITE, scr.scale);
    }
    klog!("[loader] calling ExitBootServices...");

    let (mut info, dropped_regions) = exit_boot_services(image_handle, st);
    if dropped_regions > 0 {
        klog!("[loader] WARNING: dropped {} memory map descriptors (MAX_REGIONS={})", dropped_regions, kernel::MAX_REGIONS);
    }
    info.rsdp = unsafe { *ptr::addr_of!(SAVED_RSDP) };
    if let Some(scr) = gfx() {
        // Framebuffer range for the kernel's page tables: whichever is
        // larger of what the firmware reports and what we actually draw to.
        let drawn = scr.stride as u64 * scr.height as u64 * 4;
        info.fb_base = scr.fb as u64;
        info.fb_size = (scr.fb_size as u64).max(drawn);
    }

    // ---- Kernel phase: no firmware boot services beyond this point ----
    klog!("[kernel] ExitBootServices ok - firmware boot services gone");
    // Never returns: the kernel relocates to the higher half and
    // enters shell_main() below on its own stack.
    kernel::init(info)
}

/// Kernel shell loop, entered from kernel_init_high after bring-up
/// (at the high image alias in the normal path). Never returns.
pub fn shell_main() -> ! {
    if let Some(scr) = gfx() {
        with_console_lock(|| draw_scene(&scr));
        let (rows, cols) = unsafe {
            let term = &*ptr::addr_of!(TERM);
            (term.rows as u16, term.cols as u16)
        };
        kernel::tty_set_console_winsize(rows, cols);
    }
    banner();
    klog!("[kernel] shell ready (tty0 line discipline, PS/2 keyboard + mouse)");

    let mut line = [0u8; 256];
    let mut last_uptime_sec = kernel::uptime_secs();

    loop {
        set_color(COL_GREEN);
        print("museos> ");
        set_color(COL_WHITE);

        // The tty0 line discipline echoes and edits (canonical
        // mode); we just wait for a complete line. While a
        // foreground job owns the console this loop is not
        // running (cmd sh sleeps), so input goes to the job.
        let len = loop {
            match kernel::console_poll_line(&mut line) {
                Some(n) => break n,
                None => {
                    // Idle until next interrupt (timer/key/mouse IRQ).
                    kernel::hlt();
                    gui_poll();
                    let now = kernel::uptime_secs();
                    if now != last_uptime_sec {
                        last_uptime_sec = now;
                        if let Some(scr) = gfx() {
                            // Recompose just the taskbar strip so the
                            // uptime/clock stays live without flicker.
                            let bar_y = (scr.height - taskbar_h(&scr)) as i32;
                            with_console_lock(|| {
                                compose_and_blit(
                                    &scr,
                                    Some((0, bar_y, scr.width, taskbar_h(&scr))),
                                )
                            });
                        }
                    }
                }
            }
        };

        // Strip the line terminator (canonical lines end in \n;
        // ^D partial lines and raw chunks may not).
        let mut end = len;
        while end > 0 && (line[end - 1] == b'\n' || line[end - 1] == b'\r') {
            end -= 1;
        }
        let cmd_line = unsafe { core::str::from_utf8_unchecked(&line[..end]) };
        if !cmd_line.trim().is_empty() {
            klog!("[shell] command: {}", cmd_line.trim());
            run_command(cmd_line);
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kernel::cli();
    kernel::halt_other_cpus();
    klog!("[kernel] PANIC: {}", info.message());
    if let Some(loc) = info.location() {
        klog!("[kernel] at {}:{}:{}", loc.file(), loc.line(), loc.column());
    }
    fatal_screen(0xFF, "rust panic", 0, 0, 0);
    loop {
        kernel::hlt();
    }
}
