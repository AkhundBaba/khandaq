//! Model file formats and the imports a pickle makes, read from bytes.
//!
//! Loading a pickle runs whatever callables it names: `GLOBAL`/`INST` name a
//! `module` and attribute directly, `STACK_GLOBAL` takes both from the two
//! strings on the stack. This walks the opcode stream (protocols 0 to 5),
//! tracks just enough of the stack and memo to resolve `STACK_GLOBAL`, and
//! never builds or calls anything. Work is linear in the input, which the
//! caller caps: each opcode costs O(1) (names are kept in a set, at most
//! [`MAX_GLOBALS`] of them), and the stack and memo stop at [`MAX_DEPTH`].

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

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

/// Stack and memo entries past this mean a stream no model needs (real model pickles: thousands).
pub const MAX_DEPTH: usize = 100_000;
/// Distinct imports past this mean a stream no model needs (real torch pickles: under 50).
pub const MAX_GLOBALS: usize = 1_000;
/// Longer strings are not kept: no module or attribute name is this long.
const MAX_NAME: usize = 256;

/// Strings are shared between stack and memo copies (`DUP`, `BINGET`), so copies cost no memory.
#[derive(Clone)]
enum Item {
    Mark,
    Str(Rc<str>),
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
    if b.len() > MAX_NAME {
        return Item::Other;
    }
    let s = String::from_utf8_lossy(b);
    if s.len() <= MAX_NAME { Item::Str(s.into()) } else { Item::Other }
}

/// A string argument that Python escape-decodes (`S`, `V`): with a backslash
/// its real value is not the bytes, so it stays unknown and a `STACK_GLOBAL`
/// over it counts as unresolved (decoding escapes is not worth the code).
fn escaped(b: &[u8]) -> Item {
    if b.contains(&b'\\') { Item::Other } else { text(b) }
}

/// A protocol 0 string argument: `'quoted'` or `"quoted"`.
fn quoted(b: &[u8]) -> Item {
    match b {
        [q @ (b'\'' | b'"'), inner @ .., last] if last == q => escaped(inner),
        _ => Item::Other,
    }
}

/// Names come from the file: no control, bidi or invisible character. Kept
/// whole (at most [`MAX_NAME`] per part) for the danger match; the report
/// shortens them for display only.
fn plain(s: &str) -> String {
    crate::text::plain_name(s, MAX_NAME)
}

/// Records one import; `false` once more than [`MAX_GLOBALS`] distinct ones were seen.
/// A part longer than [`MAX_NAME`] is not cut (its tail could be the dangerous
/// part): the import counts as unresolved.
fn add(out: &mut Imports, seen: &mut HashSet<String>, module: &[u8], name: &[u8]) -> bool {
    if module.len() > MAX_NAME || name.len() > MAX_NAME {
        out.unresolved += 1;
        return true;
    }
    let g = format!("{}.{}", plain(&String::from_utf8_lossy(module)), plain(&String::from_utf8_lossy(name)));
    if seen.insert(g.clone()) {
        if seen.len() > MAX_GLOBALS {
            return false;
        }
        out.globals.push(g);
    }
    true
}

/// Walks every pickle in `data`, one after another (legacy `torch.save` writes several).
pub fn imports(data: &[u8]) -> Imports {
    let mut out = Imports { globals: Vec::new(), unresolved: 0, end: End::Done };
    let mut r = Reader { b: data, pos: 0 };
    let mut stack: Vec<Item> = Vec::new();
    let mut memo: HashMap<usize, Item> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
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
                // EXT1/2/4 import through the copyreg extension registry, which is empty unless a program fills it.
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
                    stack.push(escaped(l));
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
                    let (module, name) = (r.line()?, r.line()?);
                    if !add(&mut out, &mut seen, module, name) {
                        return Some(false);
                    }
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
                        (Item::Str(m), Item::Str(a)) => {
                            if !add(&mut out, &mut seen, m.as_bytes(), a.as_bytes()) {
                                return Some(false);
                            }
                        }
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
/// (and its submodules) or one `module.name`, anywhere in the dotted path.
/// Protocol 4 resolves dots in the attribute name too, so `glob` + `os.system`
/// (or `torch.os.system`) reaches `os.system`; no legitimate model global has
/// `.os.`, `.sys.` and the like inside it.
pub fn dangerous<'a>(globals: &'a [String], list: &[String]) -> Vec<&'a str> {
    globals
        .iter()
        .filter(|g| {
            list.iter().any(|d| {
                let module = g.rsplit_once('.').map_or(g.as_str(), |(m, _)| m);
                *g == d
                    || module == d
                    || module.starts_with(&format!("{d}."))
                    || g.contains(&format!(".{d}."))
                    || g.ends_with(&format!(".{d}"))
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

    /// Bypasses the review found: dotted names resolved by protocol 4 and escaped strings.
    #[test]
    fn dotted_and_escaped_names_are_caught() {
        let p = b"\x80\x04\x8c\x04glob\x8c\x09os.getcwd\x93.";
        let got = imports(p);
        assert_eq!(got.globals, ["glob.os.getcwd"]);
        assert_eq!(dangerous(&got.globals, &list()), ["glob.os.getcwd"]);
        let p = b"\x80\x04cglob\nos.system\n.";
        assert_eq!(dangerous(&imports(p).globals, &list()), ["glob.os.system"]);
        let torch: Vec<String> = vec!["torch.os.system".into(), "x.builtins.exec".into()];
        assert_eq!(dangerous(&torch, &list()).len(), 2);
        // `S'o\x73'` and `Vo\u0073` decode to "os" in Python: unknown here, so unresolved.
        let p = b"\x80\x02S'o\\x73'\nS'system'\n\x93.";
        assert_eq!(imports(p).unresolved, 1);
        let p = b"\x80\x02Vo\\u0073\nVsystem\n\x93.";
        assert_eq!(imports(p).unresolved, 1);
    }

    #[test]
    fn many_distinct_globals_stop_the_walk() {
        let mut p = vec![0x80, 2];
        for i in 0..2_000 {
            p.extend_from_slice(format!("cm{i}\nf\n0").as_bytes());
        }
        p.push(b'.');
        let got = imports(&p);
        assert_eq!(got.end, End::Invalid);
        assert!(got.globals.len() <= MAX_GLOBALS);
        // The same global again and again is one entry and fine.
        let mut p = vec![0x80, 2];
        for _ in 0..5_000 {
            p.extend_from_slice(b"cm\nf\n0");
        }
        p.push(b'.');
        assert_eq!((imports(&p).end, imports(&p).globals.len()), (End::Done, 1));
    }

    /// A long dotted path keeps its dangerous tail for the match.
    #[test]
    fn long_dotted_names_are_matched_whole() {
        let name = format!("{}os.system", "nn.modules.module.torch.".repeat(4));
        assert!(name.len() > 80);
        let mut p = vec![0x80, 4, 0x8c, 5];
        p.extend_from_slice(b"torch");
        p.extend_from_slice(&[0x8c, name.len() as u8]);
        p.extend_from_slice(name.as_bytes());
        p.extend_from_slice(&[0x93, b'.']);
        let got = imports(&p);
        assert_eq!(dangerous(&got.globals, &list()).len(), 1);
        // A part past MAX_NAME is not cut but counted as computed.
        let long = format!("cglob\n{}os.system\n.", "a.".repeat(200));
        let got = imports(long.as_bytes());
        assert_eq!((got.globals.len(), got.unresolved), (0, 1));
    }

    #[test]
    fn shown_names_drop_invisible_characters() {
        let got = imports("\u{80}".as_bytes()); // not a pickle: nothing
        assert!(got.globals.is_empty());
        let mut p = b"cos\xe2\x80\xae\n".to_vec(); // os + RIGHT-TO-LEFT OVERRIDE
        p.extend_from_slice("sys\u{E0041}tem\n.".as_bytes());
        assert_eq!(imports(&p).globals, ["os.system"]);
    }

    #[test]
    fn dangerous_matches_modules_and_names() {
        let g: Vec<String> =
            ["os.path.join", "posix.system", "builtins.eval", "builtins.list", "osmium.x", "torch.load"].map(String::from).to_vec();
        assert_eq!(dangerous(&g, &list()), ["os.path.join", "posix.system", "builtins.eval"]);
    }
}
