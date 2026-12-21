//! UCI, the OpenWrt configuration syntax: `config`, `option` and `list` lines.

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    One(String),
    List(Vec<String>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub kind: String,
    pub name: Option<String>,
    pub options: Vec<(String, Value)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Doc(pub Vec<Section>);

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Shell-like word splitting: quotes, backslash outside single quotes, `#` comments.
fn words(line: &str) -> Result<Vec<String>, String> {
    let (mut out, mut cur, mut quote) = (Vec::new(), None::<String>, None);
    let mut it = line.chars();
    while let Some(c) = it.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '\'' | '"') => {
                quote = Some(c);
                cur.get_or_insert_default();
            }
            (None | Some('"'), '\\') => {
                cur.get_or_insert_default().push(it.next().ok_or("trailing backslash")?);
            }
            (None, '#') if cur.is_none() => break,
            (None, c) if c.is_whitespace() => out.extend(cur.take()),
            (_, c) => cur.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".into());
    }
    out.extend(cur);
    Ok(out)
}

impl Section {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.options.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
            Value::One(s) => Some(s.as_str()),
            Value::List(l) => l.first().map(String::as_str),
        })
    }

    /// A list, or a single option split on whitespace (UCI treats them alike).
    pub fn list(&self, key: &str) -> Vec<String> {
        match self.options.iter().find(|(k, _)| k == key) {
            Some((_, Value::List(l))) => l.clone(),
            Some((_, Value::One(s))) => s.split_whitespace().map(String::from).collect(),
            None => Vec::new(),
        }
    }

    pub fn set(&mut self, key: &str, value: Value) {
        match self.options.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value,
            None => self.options.push((key.into(), value)),
        }
    }
}

impl Doc {
    pub fn parse(text: &str) -> Result<Doc, String> {
        let mut doc = Doc::default();
        for (n, line) in text.lines().enumerate() {
            let at = |e: String| format!("line {}: {e}", n + 1);
            let w = words(line).map_err(at)?;
            let w: Vec<&str> = w.iter().map(String::as_str).collect();
            match w[..] {
                [] => {}
                ["package", _] => {}
                ["config", kind] if is_ident(kind) => doc.0.push(Section { kind: kind.into(), name: None, options: vec![] }),
                ["config", kind, name] if is_ident(kind) && is_ident(name) => {
                    doc.0.push(Section { kind: kind.into(), name: Some(name.into()), options: vec![] })
                }
                [what @ ("option" | "list"), key, value] if is_ident(key) => {
                    let s = doc.0.last_mut().ok_or_else(|| at(format!("{what} outside a section")))?;
                    if what == "option" {
                        s.set(key, Value::One(value.into()));
                    } else {
                        match s.options.iter_mut().find(|(k, _)| k == key) {
                            Some((_, Value::List(l))) => l.push(value.into()),
                            Some(_) => return Err(at(format!("'{key}' is both option and list"))),
                            None => s.options.push((key.into(), Value::List(vec![value.into()]))),
                        }
                    }
                }
                _ => return Err(at(format!("cannot parse '{}'", line.trim()))),
            }
        }
        Ok(doc)
    }

    pub fn of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Section> {
        self.0.iter().filter(move |s| s.kind == kind)
    }

    pub fn named(&self, kind: &str, name: &str) -> Option<&Section> {
        self.0.iter().find(|s| s.kind == kind && s.name.as_deref() == Some(name))
    }

    /// Resolve `name` or `@kind[index]`, as the `uci` command does.
    pub fn select(&mut self, sel: &str) -> Option<&mut Section> {
        if let Some(rest) = sel.strip_prefix('@') {
            let (kind, idx) = rest.strip_suffix(']')?.split_once('[')?;
            let idx: usize = idx.parse().ok()?;
            return self.0.iter_mut().filter(|s| s.kind == kind).nth(idx);
        }
        self.0.iter_mut().find(|s| s.name.as_deref() == Some(sel))
    }
}

impl std::fmt::Display for Doc {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        for (i, s) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            match &s.name {
                Some(n) => writeln!(f, "config {} {}", s.kind, q(n))?,
                None => writeln!(f, "config {}", s.kind)?,
            }
            for (k, v) in &s.options {
                match v {
                    Value::One(v) => writeln!(f, "\toption {k} {}", q(v))?,
                    Value::List(l) => l.iter().try_for_each(|v| writeln!(f, "\tlist {k} {}", q(v)))?,
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openwrt_syntax() {
        let d = Doc::parse("package x\nconfig interface 'lan' # c\n\toption a \"b c\"\n\tlist p eth0\n\tlist p 'eth1'\n").unwrap();
        let s = d.named("interface", "lan").unwrap();
        assert_eq!(s.get("a"), Some("b c"));
        assert_eq!(s.list("p"), ["eth0", "eth1"]);
    }

    #[test]
    fn round_trips_awkward_values() {
        let mut d = Doc::parse("config a\n\toption k ''\n").unwrap();
        d.0[0].set("q", Value::One("it's \"x\" \\ #1".into()));
        assert_eq!(Doc::parse(&d.to_string()).unwrap(), d);
    }

    #[test]
    fn rejects_garbage() {
        for bad in ["option a b", "config", "config a\noption x", "config a 'b", "config a\noption a b\nlist a c"] {
            assert!(Doc::parse(bad).is_err(), "{bad}");
        }
    }
}
