//! Every line this crate prints may hold what is in the store or what another service wrote, so
//! the four print macros go through `vti_common::terminal::line_text` in the whole crate. This
//! module stands before the others at both roots, `lib.rs` and `main.rs`, which is what puts the
//! macros in scope there. Clippy refuses the standard ones.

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

/// First in a function that shows what someone decides on: from here to its end, only `tell!` and
/// `tell_err!` print, and the other four do not compile. The two mark the rows that a long line
/// goes on in, and tests hear them.
#[allow(unused_macros)]
macro_rules! only_tell {
    () => {
        #[allow(unused_macros)]
        macro_rules! println {
            () => {
                ::std::compile_error!("use `tell!`")
            };
        }
        #[allow(unused_macros)]
        macro_rules! print {
            () => {
                ::std::compile_error!("use `tell!`")
            };
        }
        #[allow(unused_macros)]
        macro_rules! eprintln {
            () => {
                ::std::compile_error!("use `tell_err!`")
            };
        }
        #[allow(unused_macros)]
        macro_rules! eprint {
            () => {
                ::std::compile_error!("use `tell_err!`")
            };
        }
    };
}
