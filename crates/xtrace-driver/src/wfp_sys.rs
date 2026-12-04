//! build.rs で生成した WFP (fwpsk.h / fwpmk.h) と NDIS の NET_BUFFER_LIST のバインディング。

#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    unused_imports,
    unsafe_op_in_unsafe_fn,
    clippy::all
)]

use wdk_sys::*;

include!(concat!(env!("OUT_DIR"), "/wfp.rs"));
