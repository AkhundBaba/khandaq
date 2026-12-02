//! Shared fixtures for the integration tests: minimal PE programs built at
//! run time, so no real program (and no malware) is ever committed.

#![allow(dead_code)]

/// A minimal PE32 program: one executable section holding `code`, no
/// imports, no signature.
pub fn pe(code: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x200];
    f[0..2].copy_from_slice(b"MZ");
    f[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    f[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    f[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes()); // i386
    f[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
    f[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // optional header size
    f[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes()); // executable, 32-bit
    let opt = coff + 20;
    f[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    f[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry point
    f[opt + 28..opt + 32].copy_from_slice(&0x400000u32.to_le_bytes()); // image base
    f[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    f[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    f[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    let size = code.len().div_ceil(0x200) * 0x200;
    f[opt + 56..opt + 60].copy_from_slice(&((0x1000 + size as u32).div_ceil(0x1000) * 0x1000 + 0x1000).to_le_bytes());
    f[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // headers
    f[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI
    f[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // data directories
    let sec = opt + 0xE0;
    f[sec..sec + 5].copy_from_slice(b".text");
    f[sec + 8..sec + 12].copy_from_slice(&(size as u32).to_le_bytes());
    f[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    f[sec + 16..sec + 20].copy_from_slice(&(size as u32).to_le_bytes());
    f[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    f[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code, read, execute
    let mut body = code.to_vec();
    body.resize(size, 0);
    f.extend_from_slice(&body);
    f
}

pub fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// `pe(code)` with an import table naming `imports` (DLL, functions), so the
/// import-based rules can be exercised without any real program.
pub fn pe_importing(imports: &[(&str, &[&str])], extra: &[u8]) -> Vec<u8> {
    const BASE: u32 = 0x1000;
    let mut body = vec![0u8; (imports.len() + 1) * 20];
    for (i, (dll, funcs)) in imports.iter().enumerate() {
        let name_rva = BASE + body.len() as u32;
        body.extend_from_slice(dll.as_bytes());
        body.push(0);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let thunks_at = body.len();
        let hints_at = thunks_at + (funcs.len() + 1) * 4;
        let mut hints = Vec::new();
        let mut thunks = Vec::new();
        for func in *funcs {
            thunks.extend_from_slice(&(BASE + (hints_at + hints.len()) as u32).to_le_bytes());
            hints.extend_from_slice(&0u16.to_le_bytes());
            hints.extend_from_slice(func.as_bytes());
            hints.push(0);
            if hints.len() % 2 != 0 {
                hints.push(0);
            }
        }
        thunks.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&thunks);
        body.extend_from_slice(&hints);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let d = i * 20;
        body[d..d + 4].copy_from_slice(&(BASE + thunks_at as u32).to_le_bytes()); // OriginalFirstThunk
        body[d + 12..d + 16].copy_from_slice(&name_rva.to_le_bytes());
        body[d + 16..d + 20].copy_from_slice(&(BASE + thunks_at as u32).to_le_bytes()); // FirstThunk
    }
    let table_size = body.len() as u32;
    body.extend_from_slice(extra);
    let mut f = pe(&body);
    f[0xC0..0xC4].copy_from_slice(&BASE.to_le_bytes()); // import directory
    f[0xC4..0xC8].copy_from_slice(&table_size.to_le_bytes());
    f
}
