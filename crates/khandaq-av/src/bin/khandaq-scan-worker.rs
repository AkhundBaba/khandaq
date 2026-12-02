//! `khandaq-scan-worker`: the sandboxed process that parses files for the
//! scanner (see `khandaq_av::worker`). Only the agent starts it. Kept tiny on
//! purpose: it links little beyond YARA-X and the unpacker, so few DLLs load
//! inside the Windows AppContainer and little code runs before the sandbox.

fn main() {
    std::process::exit(khandaq_av::worker::serve());
}
