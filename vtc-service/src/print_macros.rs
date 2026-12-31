//! Every line this crate prints may hold what is in the store or what another service wrote, so
//! the four print macros go through `vti_common::terminal::line_text` in the whole crate. This
//! module stands before the others at both roots, `lib.rs` and `main.rs`, which is what puts the
//! macros in scope there. Output that is data goes through `::std`.

#[allow(unused_macros)]
macro_rules! println {
    ($($arg:tt)*) => { ::vti_common::terminal_println!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => { ::vti_common::terminal_print!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($arg:tt)*) => { ::vti_common::terminal_eprintln!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => { ::vti_common::terminal_eprint!($($arg)*) };
}
