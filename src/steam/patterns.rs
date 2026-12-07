use crate::config::AnchorValue;

/// Every offset in `haystack` where `anchor` matches.
pub fn find(haystack: &[u8], anchor: &AnchorValue) -> Vec<usize> {
    match anchor {
        AnchorValue::Pattern(pattern) => find_pattern(haystack, pattern),
        AnchorValue::Text(text) => find_exact(haystack, text.as_bytes()),
        AnchorValue::Rva(rva) => find_exact(haystack, &rva.to_le_bytes()),
    }
}

/// Signed delta applied to an anchor hit, e.g. a call site to reach its callee.
pub fn apply_offset(hit: usize, offset: i64) -> Option<usize> {
    hit.checked_add_signed(offset as isize)
}

fn find_exact(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, window)| (window == needle).then_some(i))
        .collect()
}

fn find_pattern(haystack: &[u8], pattern: &[Option<u8>]) -> Vec<usize> {
    if pattern.is_empty() || pattern.len() > haystack.len() {
        return Vec::new();
    }

    // Search the longest literal run, then verify each hit around it. Full
    // wildcard scans over a 50 MB image are far too slow.
    let Some((run_at, run)) = longest_run(pattern) else {
        return Vec::new();
    };
    let needle: Vec<u8> = run.iter().filter_map(|b| *b).collect();

    find_exact(haystack, &needle)
        .into_iter()
        .filter_map(|hit| hit.checked_sub(run_at))
        .filter(|&start| matches_at(haystack, start, pattern))
        .collect()
}

fn longest_run(pattern: &[Option<u8>]) -> Option<(usize, &[Option<u8>])> {
    let mut best: Option<(usize, &[Option<u8>])> = None;
    let mut start = 0;
    while start < pattern.len() {
        if pattern[start].is_none() {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < pattern.len() && pattern[end].is_some() {
            end += 1;
        }
        let run = &pattern[start..end];
        if best.is_none_or(|(_, b)| run.len() > b.len()) {
            best = Some((start, run));
        }
        start = end;
    }
    best
}

fn matches_at(haystack: &[u8], start: usize, pattern: &[Option<u8>]) -> bool {
    let Some(window) = haystack.get(start..start + pattern.len()) else {
        return false;
    };
    window
        .iter()
        .zip(pattern)
        .all(|(byte, want)| want.is_none_or(|want| want == *byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_text_and_bytes() {
        let hay = b"..IClientUtils..IClientUtils..";
        assert_eq!(
            find(hay, &AnchorValue::Text("IClientUtils".into())),
            vec![2, 16]
        );
        let dots = AnchorValue::Pattern(vec![Some(0x2E), Some(0x2E)]);
        assert_eq!(find(hay, &dots), vec![0, 14, 28]);
    }

    #[test]
    fn finds_rva_little_endian() {
        let hay = [0x00, 0x90, 0xDC, 0x98, 0x00];
        assert_eq!(find(&hay, &AnchorValue::Rva(0x98DC90)), vec![1]);
    }

    #[test]
    fn wildcards_match() {
        let hay = [0x8B, 0x81, 0x11, 0x22, 0x8B, 0x81, 0x11, 0x33];
        let pattern = AnchorValue::Pattern(vec![Some(0x8B), Some(0x81), Some(0x11), None]);
        assert_eq!(find(&hay, &pattern), vec![0, 4]);
    }

    #[test]
    fn empty_needle_matches_nothing() {
        assert!(find(b"abc", &AnchorValue::Text(String::new())).is_empty());
        assert!(find(b"abc", &AnchorValue::Pattern(vec![])).is_empty());
    }

    #[test]
    fn offset_is_signed_and_checked() {
        assert_eq!(apply_offset(100, -16), Some(84));
        assert_eq!(apply_offset(100, 16), Some(116));
        assert_eq!(apply_offset(0, -1), None);
    }
}
