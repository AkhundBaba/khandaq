//! Model file formats and the imports a pickle makes, read from bytes.
//!
//! Loading a pickle runs whatever callables it names: `GLOBAL`/`INST` name a
//! `module` and attribute directly, `STACK_GLOBAL` takes both from the two
//! strings on the stack. This walks the opcode stream (protocols 0 to 5),
//! tracks just enough of the stack and memo to resolve `STACK_GLOBAL`, and
//! never builds or calls anything. Work is bounded by the input, which the
//! caller caps, and by [`MAX_DEPTH`].

use std::collections::HashMap;

/// What the first bytes of a model file say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A raw pickle, protocol 2 or later (legacy `torch.save`, joblib, `.pkl`).
    Pickle,
    /// A zip archive (PyTorch 1.6+ saves `<name>/data.pkl` inside one).
    Zip,
    Safetensors,
    Gguf,
    Other,
}

/// Largest safetensors header taken as real (the format caps it at 100 MB).
const MAX_SAFETENSORS_HEADER: u64 = 100_000_000;

pub fn sniff(head: &[u8]) -> Format {
    match head {
        [b'P', b'K', 3, 4, ..] => Format::Zip,
        [b'G', b'G', b'U', b'F', ..] => Format::Gguf,
        [0x80, 2..=5, ..] => Format::Pickle,
        [a, b, c, d, e, f, g, h, b'{', ..] => {
            let n = u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]);
            if (2..=MAX_SAFETENSORS_HEADER).contains(&n) { Format::Safetensors } else { Format::Other }
        }
        _ => Format::Other,
    }
}

/// How the walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Every pickle in the input ended with `STOP`.
    Done,
    /// The input stopped inside a pickle (the caller's size cap).
    Truncated,
    /// Not a pickle the standard unpickler would accept, or too deep to follow.
    Invalid,
}

/// The imports one pickle stream makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imports {
    /// `module.name`, once each, in order of appearance.
    pub globals: Vec<String>,
    /// `STACK_GLOBAL`s whose module or name is not a plain string.
    pub unresolved: usize,
    pub end: End,
}

/// Stack and memo entries past this mean a stream no model needs.
pub const MAX_DEPTH: usize = 1_000_000;
/// Longer strings are not kept: no module or attribute name is this long.
const MAX_NAME: usize = 256;

#[derive(Clone)]
enum Item {
    Mark,
    Str(String),
    Other,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn uint(&mut self, n: usize) -> Option<usize> {
        let s = self.take(n)?;
        let v = s.iter().rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
        usize::try_from(v).ok()
    }
    fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.b.get(self.pos..)?;
        let n = rest.iter().position(|&x| x == b'\n')?;
        self.pos += n + 1;
        Some(rest[..n].strip_suffix(b"\r").unwrap_or(&rest[..n]))
    }
    /// A length-prefixed value of `len` bytes' length field.
    fn counted(&mut self, len: usize) -> Option<&'a [u8]> {
        let n = self.uint(len)?;
        self.take(n)
    }
}

fn text(b: &[u8]) -> Item {
    if b.len() <= MAX_NAME { Item::Str(String::from_utf8_lossy(b).into_owned()) } else { Item::Other }
}

/// A protocol 0 string argument: `'quoted'` or `"quoted"`; escapes are rare in names and left as they are.
fn quoted(b: &[u8]) -> Item {
    match b {
        [q @ (b'\'' | b'"'), inner @ .., last] if last == q => text(inner),
        _ => Item::Other,
    }
}

/// Shown names are cut short and stripped of control characters: they come from the file.
fn shown(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

fn add(out: &mut Imports, module: &str, name: &str) {
    let g = format!("{}.{}", shown(module), shown(name));
    if !out.globals.contains(&g) {
        out.globals.push(g);
    }
}

/// Walks every pickle in `data`, one after another (legacy `torch.save` writes several).
pub fn imports(data: &[u8]) -> Imports {
    let mut out = Imports { globals: Vec::new(), unresolved: 0, end: End::Done };
    let mut r = Reader { b: data, pos: 0 };
    let mut stack: Vec<Item> = Vec::new();
    let mut memo: HashMap<usize, Item> = HashMap::new();
    let mut in_pickle = false;
    loop {
        if !in_pickle {
            // Another pickle follows only if it starts like one.
            if r.pos >= data.len() || (r.pos > 0 && data[r.pos] != 0x80) {
                return out;
            }
            in_pickle = true;
            stack.clear();
            memo.clear();
        }
        let Some(&op) = data.get(r.pos) else {
            out.end = End::Truncated;
            return out;
        };
        r.pos += 1;
        if stack.len() > MAX_DEPTH || memo.len() > MAX_DEPTH {
            out.end = End::Invalid;
            return out;
        }
        let pop_mark = |stack: &mut Vec<Item>| -> bool {
            match stack.iter().rposition(|x| matches!(x, Item::Mark)) {
                Some(i) => {
                    stack.truncate(i);
                    true
                }
                None => false,
            }
        };
        let pop = |stack: &mut Vec<Item>, n: usize| -> bool {
            match stack.len().checked_sub(n) {
                Some(k) => {
                    stack.truncate(k);
                    true
                }
                None => false,
            }
        };
        // None: the input ended inside an argument. Some(false): not a valid pickle.
        let step: Option<bool> = (|| {
            Some(match op {
                b'.' => {
                    in_pickle = false;
                    true
                }
                // Values pushed from an argument that is not a string.
                b'I' | b'L' | b'F' => {
                    r.line()?;
                    stack.push(Item::Other);
                    true
                }
                b'J' => {
                    r.take(4)?;
                    stack.push(Item::Other);
                    true
                }
                b'K' => {
                    r.take(1)?;
                    stack.push(Item::Other);
                    true
                }
                b'M' => {
                    r.take(2)?;
                    stack.push(Item::Other);
                    true
                }
                b'G' => {
                    r.take(8)?;
                    stack.push(Item::Other);
                    true
                }
                0x8a => {
                    r.counted(1)?;
                    stack.push(Item::Other);
                    true
                }
                0x8b => {
                    r.counted(4)?;
                    stack.push(Item::Other);
                    true
                }
                b'B' => {
                    r.counted(4)?;
                    stack.push(Item::Other);
                    true
                }
                b'C' => {
                    r.counted(1)?;
                    stack.push(Item::Other);
                    true
                }
                0x8e | 0x96 => {
                    r.counted(8)?;
                    stack.push(Item::Other);
                    true
                }
                0x82 => {
                    r.take(1)?;
                    stack.push(Item::Other);
                    true
                }
                0x83 => {
                    r.take(2)?;
                    stack.push(Item::Other);
                    true
                }
                0x84 => {
                    r.take(4)?;
                    stack.push(Item::Other);
                    true
                }
                b'P' => {
                    r.line()?;
                    stack.push(Item::Other);
                    true
                }
                // Strings.
                b'S' => {
                    let l = r.line()?;
                    stack.push(quoted(l));
                    true
                }
                b'V' => {
                    let l = r.line()?;
                    stack.push(text(l));
                    true
                }
                b'T' | b'X' => {
                    let s = r.counted(4)?;
                    stack.push(text(s));
                    true
                }
                b'U' | 0x8c => {
                    let s = r.counted(1)?;
                    stack.push(text(s));
                    true
                }
                0x8d => {
                    let s = r.counted(8)?;
                    stack.push(text(s));
                    true
                }
                // Plain pushes.
                b'N' | 0x88 | 0x89 | b']' | b'}' | b')' | 0x8f | 0x97 => {
                    stack.push(Item::Other);
                    true
                }
                b'(' => {
                    stack.push(Item::Mark);
                    true
                }
                // Imports.
                b'c' | b'i' => {
                    let module = String::from_utf8_lossy(r.line()?).into_owned();
                    let name = String::from_utf8_lossy(r.line()?).into_owned();
                    add(&mut out, &module, &name);
                    // INST also builds an instance from the items above the mark.
                    if op == b'i' && !pop_mark(&mut stack) {
                        return Some(false);
                    }
                    stack.push(Item::Other);
                    true
                }
                0x93 => {
                    let n = stack.len();
                    if n < 2 {
                        return Some(false);
                    }
                    match (&stack[n - 2], &stack[n - 1]) {
                        (Item::Str(m), Item::Str(a)) => add(&mut out, m, a),
                        _ => out.unresolved += 1,
                    }
                    stack.truncate(n - 2);
                    stack.push(Item::Other);
                    true
                }
                // Memo.
                b'p' => {
                    let idx = std::str::from_utf8(r.line()?).ok().and_then(|s| s.trim().parse().ok());
                    match (idx, stack.last()) {
                        (Some(i), Some(top)) => {
                            memo.insert(i, top.clone());
                            true
                        }
                        _ => false,
                    }
                }
                b'q' | b'r' => {
                    let i = r.uint(if op == b'q' { 1 } else { 4 })?;
                    match stack.last() {
                        Some(top) => {
                            memo.insert(i, top.clone());
                            true
                        }
                        None => false,
                    }
                }
                0x94 => match stack.last() {
                    Some(top) => {
                        memo.insert(memo.len(), top.clone());
                        true
                    }
                    None => false,
                },
                b'g' => {
                    let idx = std::str::from_utf8(r.line()?).ok().and_then(|s| s.trim().parse::<usize>().ok());
                    match idx.and_then(|i| memo.get(&i)) {
                        Some(x) => {
                            stack.push(x.clone());
                            true
                        }
                        None => false,
                    }
                }
                b'h' | b'j' => {
                    let i = r.uint(if op == b'h' { 1 } else { 4 })?;
                    match memo.get(&i) {
                        Some(x) => {
                            stack.push(x.clone());
                            true
                        }
                        None => false,
                    }
                }
                // Stack shape only.
                b'0' => pop(&mut stack, 1),
                b'1' => pop_mark(&mut stack),
                b'2' => match stack.last().cloned() {
                    Some(x) => {
                        stack.push(x);
                        true
                    }
                    None => false,
                },
                b'a' | b'b' => pop(&mut stack, 1),
                b's' => pop(&mut stack, 2),
                b'e' | b'u' | 0x90 => pop_mark(&mut stack),
                b't' | b'l' | b'd' | 0x91 | b'o' => {
                    let ok = pop_mark(&mut stack);
                    stack.push(Item::Other);
                    ok
                }
                0x85 | b'Q' => {
                    pop(&mut stack, 1) && {
                        stack.push(Item::Other);
                        true
                    }
                }
                0x86 | b'R' | 0x81 => {
                    pop(&mut stack, 2) && {
                        stack.push(Item::Other);
                        true
                    }
                }
                0x87 | 0x92 => {
                    pop(&mut stack, 3) && {
                        stack.push(Item::Other);
                        true
                    }
                }
                0x80 => r.take(1).map(|_| true)?,
                0x95 => r.take(8).map(|_| true)?,
                0x98 => !stack.is_empty(),
                _ => false,
            })
        })();
        match step {
            Some(true) => {}
            Some(false) => {
                out.end = End::Invalid;
                return out;
            }
            None => {
                out.end = End::Truncated;
                return out;
            }
        }
    }
}

/// The imports that match the catalogue's `dangerous` list: a whole module
/// (and its submodules) or one `module.name`.
pub fn dangerous<'a>(globals: &'a [String], list: &[String]) -> Vec<&'a str> {
    globals
        .iter()
        .filter(|g| {
            list.iter().any(|d| {
                let module = g.rsplit_once('.').map_or(g.as_str(), |(m, _)| m);
                *g == d || module == d || module.starts_with(&format!("{d}."))
            })
        })
        .map(String::as_str)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> Vec<String> {
        crate::catalogue::choose(None).models.dangerous
    }

    /// `SHORT_BINUNICODE` of `s`.
    fn su(s: &str) -> Vec<u8> {
        let mut v = vec![0x8c, s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        v
    }

    /// A protocol 4 pickle like `pickle.dumps` makes for an object whose
    /// `__reduce__` returns `(os.system, ("echo hi",))`: built by hand, never run.
    fn malicious() -> Vec<u8> {
        let mut p = vec![0x80, 4, 0x95, 0, 0, 0, 0, 0, 0, 0, 0];
        p.extend(su("os"));
        p.push(0x94);
        p.extend(su("system"));
        p.push(0x94);
        p.push(0x93); // STACK_GLOBAL
        p.push(0x94);
        p.extend(su("echo hi"));
        p.push(0x94);
        p.push(0x85); // TUPLE1
        p.push(0x94);
        p.push(b'R'); // REDUCE
        p.push(0x94);
        p.push(b'.');
        p
    }

    #[test]
    fn sniffs_formats() {
        assert_eq!(sniff(b"PK\x03\x04rest"), Format::Zip);
        assert_eq!(sniff(b"GGUF\x03\0\0\0"), Format::Gguf);
        assert_eq!(sniff(&[0x80, 2, 0x8a, 0x0a]), Format::Pickle);
        assert_eq!(sniff(&[0x80, 9]), Format::Other);
        let mut st = 120u64.to_le_bytes().to_vec();
        st.extend_from_slice(b"{\"__metadata__\":{}}");
        assert_eq!(sniff(&st), Format::Safetensors);
        let mut huge = u64::MAX.to_le_bytes().to_vec();
        huge.push(b'{');
        assert_eq!(sniff(&huge), Format::Other);
        assert_eq!(sniff(b""), Format::Other);
    }

    #[test]
    fn finds_a_stack_global_through_the_memo() {
        let got = imports(&malicious());
        assert_eq!(got, Imports { globals: vec!["os.system".into()], unresolved: 0, end: End::Done });
        assert_eq!(dangerous(&got.globals, &list()), ["os.system"]);

        // The same names fetched back from the memo with BINGET.
        let mut p = vec![0x80, 4];
        p.extend(su("builtins"));
        p.extend([b'q', 0]); // BINPUT 0
        p.push(b'0'); // POP
        p.extend(su("exec"));
        p.extend([b'q', 1]);
        p.push(b'0');
        p.extend([b'h', 0, b'h', 1, 0x93, b'.']);
        let got = imports(&p);
        assert_eq!(got.globals, ["builtins.exec"]);
        assert_eq!(dangerous(&got.globals, &list()), ["builtins.exec"]);
    }

    #[test]
    fn reads_protocol_0_global_and_inst() {
        let p = b"csubprocess\ncheck_output\n(S'id'\ntR.";
        assert_eq!(imports(p).globals, ["subprocess.check_output"]);
        let p = b"(S'ls'\nios\nsystem\n.";
        let got = imports(p);
        assert_eq!((got.globals.as_slice(), got.end), (&["os.system".to_string()][..], End::Done));
    }

    #[test]
    fn a_normal_pytorch_pickle_is_not_dangerous() {
        // collections.OrderedDict() then torch._utils._rebuild_tensor_v2 via GLOBAL (protocol 2).
        let mut p = vec![0x80, 2];
        p.extend_from_slice(b"ccollections\nOrderedDict\nq\x00)Rq\x01");
        p.extend_from_slice(b"ctorch._utils\n_rebuild_tensor_v2\nq\x02");
        p.extend_from_slice(b"(X\x01\x00\x00\x00wq\x03K\x00tq\x04Rq\x05");
        p.push(b'.');
        let got = imports(&p);
        assert_eq!(got.end, End::Done);
        assert_eq!(got.globals, ["collections.OrderedDict", "torch._utils._rebuild_tensor_v2"]);
        assert!(dangerous(&got.globals, &list()).is_empty());
    }

    #[test]
    fn walks_consecutive_pickles_and_stops_at_raw_data() {
        // Legacy torch.save: magic number pickle, then the object pickle, then raw tensor bytes.
        let mut p = vec![0x80, 2, 0x8a, 2, 0x6c, 0xfc, b'.'];
        p.extend(malicious());
        p.extend_from_slice(&[0x00, 0x01, 0xff, 0x13]);
        let got = imports(&p);
        assert_eq!((got.globals.len(), got.end), (1, End::Done));
    }

    #[test]
    fn computed_names_and_bad_streams() {
        // STACK_GLOBAL over values that are not strings.
        let p = [0x80, 4, b'N', b'N', 0x93, b'.'];
        assert_eq!(imports(&p).unresolved, 1);
        // Cut short by the caller's cap.
        let m = malicious();
        assert_eq!(imports(&m[..m.len() - 3]).end, End::Truncated);
        assert_eq!(imports(&[0x80, 4, 0x8c, 200, b'a']).end, End::Truncated);
        // Unknown opcode, empty-stack pops and an unknown memo slot.
        assert_eq!(imports(&[0x80, 4, 0xff]).end, End::Invalid);
        assert_eq!(imports(&[0x80, 4, b'0', b'.']).end, End::Invalid);
        assert_eq!(imports(&[0x80, 4, b'h', 7, b'.']).end, End::Invalid);
        assert_eq!(imports(&[0x80, 4, 0x93, b'.']).end, End::Invalid);
        // Control characters in names are not shown.
        assert_eq!(imports(b"cos\x07\nsystem\n.").globals, ["os.system"]);
    }

    #[test]
    fn dangerous_matches_modules_and_names() {
        let g: Vec<String> =
            ["os.path.join", "posix.system", "builtins.eval", "builtins.list", "osmium.x", "torch.load"].map(String::from).to_vec();
        assert_eq!(dangerous(&g, &list()), ["os.path.join", "posix.system", "builtins.eval"]);
    }
}
