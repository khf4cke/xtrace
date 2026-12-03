//! build.rs で生成した Filter Manager (fltKernel.h) と ntifs.h のバインディング。

#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    unused_imports,
    clippy::all
)]

use wdk_sys::*;

include!(concat!(env!("OUT_DIR"), "/flt.rs"));
