use std::{cell::OnceCell, collections::HashMap, error::Error, fmt, fs, path::Path};

use goblin::elf::{
    Elf,
    program_header::PT_LOAD,
    section_header::{SHF_EXECINSTR, SHT_PROGBITS},
    sym::STT_FUNC,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Register};

use crate::config::AnchorValue;
use crate::steam::patterns;

/// How many bytes of the function entry go into a generated signature.
pub const AOB_LEN: usize = 32;

/// One anchor hit after function resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Address the anchor itself matched.
    pub anchor: u64,
    /// Address that led to the function: the code site for data anchors.
    pub site: u64,
    /// Start of the function containing `site`.
    pub function: u64,
    /// `function - site`, i.e. the delta to apply to the site.
    pub offset: i64,
    /// Wildcarded signature of the function entry.
    pub aob: Option<Aob>,
    /// Other functions with a byte-identical body, collapsed into this one.
    pub identical: Vec<u64>,
}

/// Byte pattern whose masked bytes are unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aob(Vec<Option<u8>>);

impl Aob {
    pub fn to_hex(&self) -> String {
        self.0
            .iter()
            .map(|b| match b {
                Some(b) => format!("{b:02X}"),
                None => "??".to_owned(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for Aob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

struct Load {
    vaddr: u64,
    offset: u64,
    size: u64,
}

struct Exec {
    vaddr: u64,
    offset: usize,
    len: usize,
}

/// Maps anchor hits in an x86/x86-64 PIC ELF to the function that contains them.
pub struct Resolver {
    image: Vec<u8>,
    loads: Vec<Load>,
    exec: Vec<Exec>,
    bitness: u32,
    got: Option<u64>,
    functions: Vec<u64>,
    xrefs: OnceCell<HashMap<u64, Vec<u64>>>,
}

impl Resolver {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Box<dyn Error>> {
        Self::new(fs::read(path)?)
    }

    pub fn new(image: Vec<u8>) -> Result<Self, Box<dyn Error>> {
        let elf = Elf::parse(&image)?;

        let loads: Vec<Load> = elf
            .program_headers
            .iter()
            .filter(|p| p.p_type == PT_LOAD && p.p_filesz > 0)
            .map(|p| Load {
                vaddr: p.p_vaddr,
                offset: p.p_offset,
                size: p.p_memsz,
            })
            .collect();

        let exec: Vec<Exec> = elf
            .section_headers
            .iter()
            .filter(|s| s.sh_flags & u64::from(SHF_EXECINSTR) != 0 && s.sh_type == SHT_PROGBITS)
            .filter_map(|s| {
                let offset = usize::try_from(s.sh_offset).ok()?;
                let len = usize::try_from(s.sh_size).ok()?;
                (offset + len <= image.len()).then_some(Exec {
                    vaddr: s.sh_addr,
                    offset,
                    len,
                })
            })
            .collect();

        let got = elf
            .section_headers
            .iter()
            .find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".got"))
            .map(|s| s.sh_addr);

        let bitness = if elf.is_64 { 64 } else { 32 };
        let functions = function_starts(&image, &elf)?;

        Ok(Self {
            image,
            loads,
            exec,
            bitness,
            got,
            functions,
            xrefs: OnceCell::new(),
        })
    }

    pub fn functions(&self) -> &[u64] {
        &self.functions
    }

    /// Resolve every hit of `anchor` to the function that contains it.
    ///
    /// Text anchors resolve through the code that references the string; byte
    /// anchors resolve through their own address when they land in code.
    pub fn resolve(
        &self,
        anchor: &AnchorValue,
        offset: i64,
    ) -> Result<Vec<Resolved>, Box<dyn Error>> {
        let mut out: Vec<Resolved> = Vec::new();
        let mut seen = HashMap::new();

        let hits: Vec<u64> = patterns::find(&self.image, anchor)
            .into_iter()
            .filter_map(|off| self.file_to_vaddr(off as u64))
            .collect();

        if hits.is_empty() {
            return Err(format!("anchor {anchor:?} matched nothing").into());
        }

        for &hit in &hits {
            let site = patterns::apply_offset(hit as usize, offset)
                .map(|v| v as u64)
                .ok_or_else(|| format!("offset {offset} underflows anchor at 0x{hit:X}"))?;

            let sites: Vec<u64> = if self.is_exec(site) {
                vec![site]
            } else {
                self.xrefs_for(site).cloned().unwrap_or_default()
            };

            for s in sites {
                let Some(function) = find_function(&self.functions, s) else {
                    continue;
                };
                if seen.insert(function, out.len()).is_none() {
                    out.push(Resolved {
                        anchor: hit,
                        site: s,
                        function,
                        offset: function as i64 - s as i64,
                        aob: self.signature(function, AOB_LEN),
                        identical: Vec::new(),
                    });
                }
            }
        }

        if out.is_empty() {
            return Err(format!(
                "anchor {anchor:?} matched {} site(s) but no function",
                hits.len()
            )
            .into());
        }

        out.sort_by_key(|r| r.function);
        self.collapse_identical(&mut out);
        Ok(out)
    }

    fn collapse_identical(&self, out: &mut Vec<Resolved>) {
        if out.len() < 2 {
            return;
        }
        let kept = collapse_identical(
            std::mem::take(out),
            |function| self.masked_body(function).unwrap_or_default(),
            |function| self.direct_calls(function),
        );
        *out = kept;
    }

    /// Wildcarded signature of the code at `addr`, capped at `max_len` bytes.
    ///
    /// Memory displacements and relative branch targets are masked because
    /// they move with struct layout and neighbouring functions. Never runs
    /// past the next function start.
    pub fn signature(&self, addr: u64, max_len: usize) -> Option<Aob> {
        let mut body = self.masked_body(addr)?;
        body.truncate(max_len);
        (!body.is_empty()).then_some(Aob(body))
    }

    /// Whole function body, one entry per byte, `None` where the byte moves
    /// with relocations or struct layout.
    fn masked_body(&self, addr: u64) -> Option<Vec<Option<u8>>> {
        let region = self
            .exec
            .iter()
            .find(|e| addr >= e.vaddr && addr < e.vaddr + e.len as u64)?;
        let start = usize::try_from(addr - region.vaddr).ok()?;
        let bytes = &self.image[region.offset..region.offset + region.len];

        let next = self.functions.partition_point(|&f| f <= addr);
        let len = match self.functions.get(next) {
            Some(&end) => usize::try_from(end - addr).ok()?.min(bytes.len() - start),
            None => bytes.len() - start,
        };

        let mut decoder = Decoder::with_ip(self.bitness, bytes, region.vaddr, DecoderOptions::NONE);
        decoder.set_position(start).ok()?;

        let mut out = Vec::with_capacity(len);
        while out.len() < len && decoder.can_decode() {
            let pos = decoder.position();
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                break;
            }

            let raw = bytes.get(pos..pos + instruction.len())?;
            let mut mask: Vec<Option<u8>> = raw.iter().copied().map(Some).collect();

            let constants = decoder.get_constant_offsets(&instruction);
            wildcard(
                &mut mask,
                constants.displacement_offset(),
                constants.displacement_size(),
            );
            if constants.immediate_size() >= 4 || has_relative_target(instruction.flow_control()) {
                wildcard(
                    &mut mask,
                    constants.immediate_offset(),
                    constants.immediate_size(),
                );
                wildcard(
                    &mut mask,
                    constants.immediate_offset2(),
                    constants.immediate_size2(),
                );
            }

            out.extend(mask);
        }

        out.truncate(len);
        // function spans include the alignment padding up to the next start,
        // which differs between otherwise identical copies
        while matches!(
            out.last(),
            Some(Some(0x00)) | Some(Some(0x90)) | Some(Some(0xCC))
        ) {
            out.pop();
        }
        (!out.is_empty()).then_some(out)
    }

    /// Direct `call rel32` sites that land on `target`. A byte scan, not a
    /// decode: good enough to rank duplicate bodies and cheap enough to run
    /// only when an anchor produced duplicates.
    fn direct_calls(&self, target: u64) -> usize {
        let mut count = 0;
        for region in &self.exec {
            let bytes = &self.image[region.offset..region.offset + region.len];
            for (i, &byte) in bytes.iter().enumerate() {
                if byte != 0xE8 {
                    continue;
                }
                let Some(rel) = bytes.get(i + 1..i + 5) else {
                    break;
                };
                let rel = i32::from_le_bytes([rel[0], rel[1], rel[2], rel[3]]);
                let next = region.vaddr + i as u64 + 5;
                if next.wrapping_add_signed(i64::from(rel)) == target {
                    count += 1;
                }
            }
        }
        count
    }

    fn file_to_vaddr(&self, offset: u64) -> Option<u64> {
        self.loads
            .iter()
            .find(|l| offset >= l.offset && offset < l.offset + l.size)
            .map(|l| l.vaddr + (offset - l.offset))
    }

    fn is_exec(&self, addr: u64) -> bool {
        self.exec
            .iter()
            .any(|e| addr >= e.vaddr && addr < e.vaddr + e.len as u64)
    }

    fn is_mapped(&self, addr: u64) -> bool {
        self.loads
            .iter()
            .any(|l| addr >= l.vaddr && addr < l.vaddr + l.size)
    }

    /// Code sites that reference `target`.
    ///
    /// x86-64 PIC addresses data as `rip + disp32`, so the target is the
    /// instruction's resolved memory address. i386 PIC keeps the GOT in a
    /// register (ebx, esi, edi, ebp or eax, depending on the function), so the
    /// effective address is `got + disp32`. Stack bases land next to the GOT,
    /// not on anchors, so they are harmless.
    fn xrefs_for(&self, target: u64) -> Option<&Vec<u64>> {
        self.xrefs
            .get_or_init(|| {
                let mut map: HashMap<u64, Vec<u64>> = HashMap::new();

                if self.bitness == 64 {
                    for region in &self.exec {
                        let mut decoder = Decoder::with_ip(
                            64,
                            &self.image[region.offset..region.offset + region.len],
                            region.vaddr,
                            DecoderOptions::NONE,
                        );
                        while decoder.can_decode() {
                            let instruction = decoder.decode();
                            if !instruction.is_ip_rel_memory_operand() {
                                continue;
                            }
                            let addr = instruction.ip_rel_memory_address();
                            if self.is_mapped(addr) {
                                map.entry(addr).or_default().push(instruction.ip());
                            }
                        }
                    }
                    return map;
                }

                let Some(got) = self.got else {
                    return map;
                };
                let got = got as u32;
                for region in &self.exec {
                    let mut decoder = Decoder::with_ip(
                        32,
                        &self.image[region.offset..region.offset + region.len],
                        region.vaddr,
                        DecoderOptions::NONE,
                    );
                    while decoder.can_decode() {
                        let instruction = decoder.decode();
                        let base = instruction.memory_base();
                        if base == Register::None
                            || matches!(base, Register::ESP | Register::EIP)
                            || instruction.is_ip_rel_memory_operand()
                        {
                            continue;
                        }
                        let addr = got.wrapping_add(instruction.memory_displacement32());
                        if self.is_mapped(addr as u64) {
                            map.entry(addr as u64).or_default().push(instruction.ip());
                        }
                    }
                }

                map
            })
            .get(&target)
    }
}

/// Templates and COMDAT duplicates are emitted once per translation unit with
/// identical bodies, so no anchor can tell the copies apart. Keep the copy that
/// most code actually calls and list the rest under `identical`.
fn collapse_identical(
    out: Vec<Resolved>,
    body_of: impl Fn(u64) -> Vec<Option<u8>>,
    calls_of: impl Fn(u64) -> usize,
) -> Vec<Resolved> {
    let mut kept: Vec<Resolved> = Vec::with_capacity(out.len());
    let mut bodies: Vec<(usize, Vec<Option<u8>>)> = Vec::new();
    let mut calls: HashMap<u64, usize> = HashMap::new();

    for candidate in out {
        let body = body_of(candidate.function);
        let twin = bodies.iter().find(|(_, b)| *b == body).map(|(i, _)| *i);
        let Some(slot) = twin else {
            bodies.push((kept.len(), body));
            kept.push(candidate);
            continue;
        };

        let current = kept[slot].function;
        let current_calls = *calls.entry(current).or_insert_with(|| calls_of(current));
        let candidate_calls = *calls
            .entry(candidate.function)
            .or_insert_with(|| calls_of(candidate.function));

        let entry = &mut kept[slot];
        if candidate_calls > current_calls {
            let old = std::mem::replace(entry, candidate);
            let mut identical = old.identical;
            identical.push(old.function);
            identical.extend(entry.identical.drain(..));
            entry.identical = identical;
        } else {
            entry.identical.push(candidate.function);
        }
    }

    kept
}

/// Greatest function start at or below `addr`.
fn find_function(functions: &[u64], addr: u64) -> Option<u64> {
    let idx = functions.partition_point(|&f| f <= addr);
    functions.get(idx.checked_sub(1)?).copied()
}

fn has_relative_target(flow: FlowControl) -> bool {
    matches!(
        flow,
        FlowControl::Call
            | FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch
            | FlowControl::XbeginXabortXend
    )
}

fn wildcard(mask: &mut [Option<u8>], offset: usize, size: usize) {
    for byte in mask.iter_mut().skip(offset).take(size) {
        *byte = None;
    }
}

fn function_starts(image: &[u8], elf: &Elf<'_>) -> Result<Vec<u64>, Box<dyn Error>> {
    if let Some(starts) = eh_frame_hdr_starts(image, elf)?
        && !starts.is_empty()
    {
        return Ok(starts);
    }

    let mut starts: Vec<u64> = elf
        .syms
        .iter()
        .chain(elf.dynsyms.iter())
        .filter(|s| s.st_type() == STT_FUNC && s.st_value != 0)
        .map(|s| s.st_value)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    Ok(starts)
}

/// Function starts from the `.eh_frame_hdr` binary search table.
fn eh_frame_hdr_starts(image: &[u8], elf: &Elf<'_>) -> Result<Option<Vec<u64>>, Box<dyn Error>> {
    let Some(section) = elf
        .section_headers
        .iter()
        .find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".eh_frame_hdr"))
    else {
        return Ok(None);
    };

    let offset = section.sh_offset as usize;
    let size = section.sh_size as usize;
    let data = image
        .get(offset..offset + size)
        .ok_or("truncated .eh_frame_hdr")?;

    let mut cursor = Cursor {
        data,
        pos: 0,
        base: section.sh_addr,
        ptr_size: if elf.is_64 { 8 } else { 4 },
    };
    cursor.take(1)?; // version

    let eh_frame_ptr_enc = cursor.take(1)?[0];
    let fde_count_enc = cursor.take(1)?[0];
    let table_enc = cursor.take(1)?[0];

    cursor.read_encoded(eh_frame_ptr_enc)?;
    let fde_count = cursor.read_encoded(fde_count_enc)?;

    let mut starts = Vec::with_capacity(fde_count as usize);
    for _ in 0..fde_count {
        starts.push(cursor.read_encoded(table_enc)?);
        cursor.read_encoded(table_enc)?; // FDE address
    }
    starts.sort_unstable();
    starts.dedup();

    Ok(Some(starts))
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    base: u64,
    ptr_size: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Box<dyn Error>> {
        let bytes = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or("truncated .eh_frame_hdr")?;
        self.pos += n;
        Ok(bytes)
    }

    fn read_encoded(&mut self, enc: u8) -> Result<u64, Box<dyn Error>> {
        let field_addr = self.base + self.pos as u64;
        let format = enc & 0x0f;
        let application = enc & 0x70;

        let value: i64 = match format {
            0x00 => self.read_uint(self.ptr_size)? as i64,
            0x02 => self.read_uint(2)? as i64,
            0x03 => self.read_uint(4)? as i64,
            0x04 => self.read_uint(8)? as i64,
            0x0a => i64::from(i16::from_le_bytes(self.take(2)?.try_into()?)),
            0x0b => i64::from(i32::from_le_bytes(self.take(4)?.try_into()?)),
            0x0c => i64::from_le_bytes(self.take(8)?.try_into()?),
            other => return Err(format!("unsupported eh_frame_hdr encoding 0x{other:02x}").into()),
        };

        let value = match application {
            0x00 => value,
            0x10 => field_addr as i64 + value,
            0x30 => self.base as i64 + value,
            other => {
                return Err(format!("unsupported eh_frame_hdr application 0x{other:02x}").into());
            }
        };

        u64::try_from(value).map_err(|_| "negative eh_frame_hdr address".into())
    }

    fn read_uint(&mut self, n: usize) -> Result<u64, Box<dyn Error>> {
        let bytes = self.take(n)?;
        Ok(bytes
            .iter()
            .rev()
            .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }
}

#[cfg(test)]
mod tests {
    use super::{Aob, Resolved, collapse_identical, find_function};

    fn resolved(function: u64) -> Resolved {
        Resolved {
            anchor: function,
            site: function,
            function,
            offset: 0,
            aob: None,
            identical: Vec::new(),
        }
    }

    #[test]
    fn collapse_keeps_the_copy_with_most_callers() {
        let out = collapse_identical(
            vec![resolved(0x10), resolved(0x20)],
            |_| vec![Some(0x55)],
            |function| if function == 0x20 { 3 } else { 1 },
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].function, 0x20);
        assert_eq!(out[0].identical, vec![0x10]);
    }

    #[test]
    fn collapse_keeps_different_bodies_apart() {
        let out = collapse_identical(
            vec![resolved(0x10), resolved(0x20)],
            |function| vec![Some(function as u8)],
            |_| 0,
        );
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn picks_greatest_start_at_or_below() {
        let functions = [0x1000, 0x1100, 0x1300];
        assert_eq!(find_function(&functions, 0x1000), Some(0x1000));
        assert_eq!(find_function(&functions, 0x1234), Some(0x1100));
        assert_eq!(find_function(&functions, 0xffff), Some(0x1300));
    }

    #[test]
    fn no_function_before_first_start() {
        assert_eq!(find_function(&[0x1000], 0x0fff), None);
        assert_eq!(find_function(&[], 0x1000), None);
    }

    #[test]
    fn aob_prints_wildcards_uppercase() {
        let aob = Aob(vec![Some(0x8b), None, Some(0x0e)]);
        assert_eq!(aob.to_hex(), "8B ?? 0E");
        assert_eq!(aob.to_string(), "8B ?? 0E");
    }
}
