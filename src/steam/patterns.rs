use crate::config::AnchorValue;

/// Every offset in `haystack` where `anchor` matches.
pub fn find(haystack: &[u8], anchor: &AnchorValue) -> Vec<usize> {
    let needle = match anchor {
        AnchorValue::Bytes(bytes) => bytes.as_slice(),
        AnchorValue::Text(text) => text.as_bytes(),
        AnchorValue::Rva(rva) => {
            return find(haystack, &AnchorValue::Bytes(rva.to_le_bytes().to_vec()));
        }
    };

    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }

    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, window)| (window == needle).then_some(i))
        .collect()
}

/// Signed delta applied to an anchor hit, e.g. a call site to reach its callee.
pub fn apply_offset(hit: usize, offset: i64) -> Option<usize> {
    hit.checked_add_signed(offset as isize)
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
        assert_eq!(
            find(hay, &AnchorValue::Bytes(vec![0x2E, 0x2E])),
            vec![0, 14, 28]
        );
    }

    #[test]
    fn finds_rva_little_endian() {
        let hay = [0x00, 0x90, 0xDC, 0x98, 0x00];
        assert_eq!(find(&hay, &AnchorValue::Rva(0x98DC90)), vec![1]);
    }

    #[test]
    fn empty_needle_matches_nothing() {
        assert!(find(b"abc", &AnchorValue::Text(String::new())).is_empty());
    }

    #[test]
    fn offset_is_signed_and_checked() {
        assert_eq!(apply_offset(100, -16), Some(84));
        assert_eq!(apply_offset(100, 16), Some(116));
        assert_eq!(apply_offset(0, -1), None);
    }
}
