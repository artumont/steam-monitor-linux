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

/// Maps anchor hits in a 32-bit PIC ELF to the function that contains them.
pub struct Resolver {
    image: Vec<u8>,
    loads: Vec<Load>,
    exec: Vec<Exec>,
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

        let functions = function_starts(&image, &elf)?;

        Ok(Self {
            image,
            loads,
            exec,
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
        Ok(out)
    }

    /// Wildcarded signature of the code at `addr`, capped at `max_len` bytes.
    ///
    /// Memory displacements and relative branch targets are masked because
    /// they move with struct layout and neighbouring functions. Never runs
    /// past the next function start.
    pub fn signature(&self, addr: u64, max_len: usize) -> Option<Aob> {
        let region = self
            .exec
            .iter()
            .find(|e| addr >= e.vaddr && addr < e.vaddr + e.len as u64)?;
        let start = usize::try_from(addr - region.vaddr).ok()?;
        let bytes = &self.image[region.offset..region.offset + region.len];

        let next = self.functions.partition_point(|&f| f <= addr);
        let max_len = match self.functions.get(next) {
            Some(&end) => max_len.min(usize::try_from(end - addr).ok()?),
            None => max_len,
        };

        let mut decoder = Decoder::with_ip(32, bytes, region.vaddr, DecoderOptions::NONE);
        decoder.set_position(start).ok()?;

        let mut out = Vec::with_capacity(max_len);
        while out.len() < max_len && decoder.can_decode() {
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

        out.truncate(max_len);
        (!out.is_empty()).then_some(Aob(out))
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

    /// Code sites that reference `target`. i386 PIC keeps the GOT in a
    /// register (ebx, esi, edi, ebp or eax, depending on the function), so the
    /// effective address is `got + disp32`. Stack bases land next to the GOT,
    /// not on anchors, so they are harmless.
    fn xrefs_for(&self, target: u64) -> Option<&Vec<u64>> {
        self.xrefs
            .get_or_init(|| {
                let Some(got) = self.got else {
                    return HashMap::new();
                };
                let got = got as u32;
                let mut map: HashMap<u64, Vec<u64>> = HashMap::new();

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
    use super::{Aob, find_function};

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
