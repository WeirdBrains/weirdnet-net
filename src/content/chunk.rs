//! Content-defined chunking with an rsync-style rolling checksum: a boundary falls where the
//! rolling sum over the last [`WINDOW`] bytes hits a pattern, so an edit only moves the
//! boundaries around it and the other chunks keep their BLAKE3 hashes.
//!
//! The checksum depends only on the last [`WINDOW`] bytes, so nothing before
//! [`MIN_CHUNK`] − [`WINDOW`] bytes into a chunk is summed, and chunks are cut from the read
//! buffer in place. Boundaries are the same as every earlier release's.
use std::io::Read;

/// Bytes the rolling checksum covers.
pub const WINDOW: usize = 64;
/// No chunk is smaller (except a file's last) ...
pub const MIN_CHUNK: usize = 16 * 1024;
/// ... or larger.
pub const MAX_CHUNK: usize = 256 * 1024;
/// Boundaries average about this far apart past the minimum.
const MASK: u32 = (1 << 16) - 1;
/// How much is read at a time.
const READ_BUF: usize = 4 * 1024 * 1024;

fn boundary(weak: u32) -> bool {
    // spread the sum's bits before testing them
    (weak.wrapping_mul(0x9E37_79B1) >> 16) & MASK == MASK
}

/// Where the current chunk's search stands: bytes looked at and rsync's two sums. The sums
/// are kept modulo 2³² and read modulo 2¹⁶, which is what rsync's masked sums are.
#[derive(Default)]
struct Cut {
    at: usize,
    a: u32,
    b: u32,
}

impl Cut {
    /// The length of the chunk starting at `d[0]`, if `d` holds enough to tell.
    fn find(&mut self, d: &[u8]) -> Option<usize> {
        const FROM: usize = MIN_CHUNK - WINDOW;
        let lim = d.len().min(MAX_CHUNK);
        if self.at < FROM {
            // nothing summed yet: the first bytes that count are FROM..
            self.at = FROM.min(lim);
        }
        let (mut i, mut a, mut b) = (self.at, self.a, self.b);
        while i < lim {
            let x = d[i] as u32;
            let out = if i >= FROM + WINDOW { d[i - WINDOW] as u32 } else { 0 };
            a = a.wrapping_add(x).wrapping_sub(out);
            b = b.wrapping_add(a).wrapping_sub(out.wrapping_mul(WINDOW as u32));
            i += 1;
            if i >= MIN_CHUNK && boundary((b << 16) | (a & 0xffff)) {
                *self = Cut::default();
                return Some(i);
            }
        }
        if i >= MAX_CHUNK {
            *self = Cut::default();
            return Some(MAX_CHUNK);
        }
        (self.at, self.a, self.b) = (i, a, b);
        None
    }
}

/// Split a reader into chunks, calling `f` with each; returns the total size.
pub fn chunks<R: Read>(mut r: R, mut f: impl FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<u64> {
    let mut buf = vec![0u8; READ_BUF];
    let (mut start, mut end, mut total) = (0usize, 0usize, 0u64);
    let mut cut = Cut::default();
    let mut eof = false;
    loop {
        while let Some(n) = cut.find(&buf[start..end]) {
            f(&buf[start..start + n])?;
            start += n;
        }
        if eof {
            if start < end {
                f(&buf[start..end])?;
            }
            return Ok(total);
        }
        // keep the unfinished chunk (under MAX_CHUNK bytes) and read more after it
        buf.copy_within(start..end, 0);
        end -= start;
        start = 0;
        while end < buf.len() {
            match r.read(&mut buf[end..]) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    end += n;
                    total += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chunker every release up to 0.8.4 shipped, byte by byte.
    fn reference(data: &[u8]) -> Vec<usize> {
        struct Rolling {
            a: u32,
            b: u32,
            win: [u8; WINDOW],
            pos: usize,
            full: bool,
        }
        impl Rolling {
            fn new() -> Self {
                Rolling { a: 0, b: 0, win: [0; WINDOW], pos: 0, full: false }
            }
            fn push(&mut self, x: u8) -> u32 {
                let out = if self.full { self.win[self.pos] as u32 } else { 0 };
                self.win[self.pos] = x;
                self.pos = (self.pos + 1) % WINDOW;
                if self.pos == 0 {
                    self.full = true;
                }
                self.a = self.a.wrapping_sub(out).wrapping_add(x as u32) & 0xffff;
                self.b = self.b.wrapping_sub((WINDOW as u32).wrapping_mul(out)).wrapping_add(self.a) & 0xffff;
                (self.b << 16) | self.a
            }
        }
        let (mut out, mut cur, mut roll) = (vec![], 0usize, Rolling::new());
        for &x in data {
            cur += 1;
            let w = roll.push(x);
            if (cur >= MIN_CHUNK && boundary(w)) || cur >= MAX_CHUNK {
                out.push(cur);
                cur = 0;
                roll = Rolling::new();
            }
        }
        if cur > 0 {
            out.push(cur);
        }
        out
    }

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            })
            .collect()
    }

    /// A reader handing out at most `step` bytes per read.
    struct Dribble<'a>(&'a [u8], usize);
    impl Read for Dribble<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(b.len()).min(self.1);
            b[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn lens(r: impl Read) -> Vec<usize> {
        let mut v = vec![];
        chunks(r, |c| {
            v.push(c.len());
            Ok(())
        })
        .unwrap();
        v
    }

    #[test]
    fn boundaries_match_the_byte_by_byte_chunker() {
        // random bytes, long runs (MAX_CHUNK cuts) and a mix, read in odd sizes
        let mut mixed = noise(3 << 20, 7);
        mixed[1 << 20..(1 << 20) + (700 << 10)].fill(0);
        for (data, seed) in [(noise(9 << 20, 1), 1), (vec![0u8; 2 << 20], 2), (mixed, 3)] {
            let want = reference(&data);
            assert_eq!(want.iter().sum::<usize>(), data.len());
            for step in [usize::MAX, 1 << 20, 65_536, 4093, 977] {
                assert_eq!(lens(Dribble(&data, step)), want, "data {seed}, reads of {step}");
            }
        }
    }

    #[test]
    fn short_and_empty_inputs() {
        assert!(lens(&[][..]).is_empty());
        for n in [1, WINDOW, MIN_CHUNK - WINDOW, MIN_CHUNK - 1, MIN_CHUNK, MIN_CHUNK + 1, MAX_CHUNK, MAX_CHUNK + 1] {
            let d = noise(n, n as u64);
            assert_eq!(lens(&d[..]), reference(&d), "{n} bytes");
        }
    }

    #[test]
    fn boundaries_are_those_of_0_8_4() {
        // (size, noise seed, chunks, BLAKE3 of the chunk lengths as big-endian u32s), made with
        // the published weirdnet-net 0.8.4's chunker
        let vectors: &[(usize, u64, usize, &str)] = &[
            (1, 0x1, 1, "a4b6064b23dbaa408b171b0fed5628afa267ef40a4f5a806ae2405e85fa6f1c4"),
            (16383, 0x1, 1, "e861c0c89707c2a5ff71cdf3eb896d5d2b3a62d0c1f51445688aa2548b751ac7"),
            (16384, 0x1, 1, "40e913186f12ab9a2712c2d34fdff0035872de111196e044dc625435a1b3af93"),
            (16385, 0x1, 1, "f02803b5e3374b19cfb5c6d7f4a825b18e983ca855762bdd8689f674a6287b6a"),
            (300000, 0x1, 6, "6b2a213724f4554bf49a8eb6b13b871bd505915b63904e0064cf684e884578bd"),
            (1048576, 0x1, 16, "f4612984e1b42fe50656e63342b84daa7b67ed4bbccd7da3563a90ec6438f64a"),
            (5242880, 0x1, 67, "9745047ff0055231ccb5b511299a564d25eec79693b8df8a52239795f20a2567"),
            (9999991, 0x1, 122, "692743439e896ac2c83a43922a46895d5822f3c4d6eb20276bfe9fb85c7cc8c1"),
            (1, 0x2a, 1, "a4b6064b23dbaa408b171b0fed5628afa267ef40a4f5a806ae2405e85fa6f1c4"),
            (16383, 0x2a, 1, "e861c0c89707c2a5ff71cdf3eb896d5d2b3a62d0c1f51445688aa2548b751ac7"),
            (16384, 0x2a, 1, "40e913186f12ab9a2712c2d34fdff0035872de111196e044dc625435a1b3af93"),
            (16385, 0x2a, 1, "f02803b5e3374b19cfb5c6d7f4a825b18e983ca855762bdd8689f674a6287b6a"),
            (300000, 0x2a, 4, "545a809e54f740e0554063e16eaecddb9cae13a2e8ae816d978a7b2d07b19a08"),
            (1048576, 0x2a, 13, "aec5301775ae7eef22be4290868c7058a012a24cc84ea9a7ac25024b581b2193"),
            (5242880, 0x2a, 59, "82129610d8e3ad3fd834172fc1c8a32119eac5a4484f2023a146befce8c9708d"),
            (9999991, 0x2a, 113, "b46dddb2210fe1214213b9d9176a38fb1ec9fc880f8628d80f1cc178631c7541"),
            (1, 0xdeadbeef, 1, "a4b6064b23dbaa408b171b0fed5628afa267ef40a4f5a806ae2405e85fa6f1c4"),
            (16383, 0xdeadbeef, 1, "e861c0c89707c2a5ff71cdf3eb896d5d2b3a62d0c1f51445688aa2548b751ac7"),
            (16384, 0xdeadbeef, 1, "40e913186f12ab9a2712c2d34fdff0035872de111196e044dc625435a1b3af93"),
            (16385, 0xdeadbeef, 1, "f02803b5e3374b19cfb5c6d7f4a825b18e983ca855762bdd8689f674a6287b6a"),
            (300000, 0xdeadbeef, 7, "b78ea15ae0569d09b8ab7b631ba8d10d2bbeaf77dce2d141fa6b828a2d7549e6"),
            (1048576, 0xdeadbeef, 19, "e95ead3e5f84ede7b51ed0c9a48654d381c13e93bc94409052c5137862461f6a"),
            (5242880, 0xdeadbeef, 75, "97b97361bc98e53ca0463e2320f3bbde956e084102b070f79386c60b18731c93"),
            (9999991, 0xdeadbeef, 122, "f8a5b7313b1742e4174f581da5006d304a817c5e3eda991332e62bb0a8197856"),
        ];
        let digest = |lens: &[usize]| blake3::hash(&lens.iter().flat_map(|l| (*l as u32).to_be_bytes()).collect::<Vec<u8>>()).to_hex().to_string();
        for &(n, seed, count, want) in vectors {
            let got = lens(&noise(n, seed)[..]);
            assert_eq!((got.len(), digest(&got).as_str()), (count, want), "{n} bytes, seed {seed:#x}");
        }
        let zeros = lens(&vec![0u8; 2 << 20][..]);
        assert_eq!((zeros.len(), digest(&zeros).as_str()), (8, "36284130fbcc7a1f0bb399573928d3baf3e62b88eefd0fe7a67aeaa30749e1d2"));
    }
}
