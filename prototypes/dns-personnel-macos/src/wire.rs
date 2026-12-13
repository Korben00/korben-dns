//! Minimal reading of a DNS answer, shared by both controllers: response
//! code, AD flag and the extended DNS errors (RFC 8914) of the OPT record.
use crate::Result;

/// Codes Unbound attaches when a signature's validity window excludes the
/// current time. The zone is fine; the clock of this computer is not.
pub const SIGNATURE_EXPIRED: u16 = 7;
pub const SIGNATURE_NOT_YET_VALID: u16 = 8;

pub struct Answer {
    pub rcode: u8,
    pub ad: bool,
    pub errors: Vec<u16>,
    pub answer_types: Vec<u16>,
}

/// The validation failed because of this computer's clock, not the data.
pub fn clock_rejected(errors: &[u16]) -> bool {
    errors
        .iter()
        .any(|code| matches!(*code, SIGNATURE_EXPIRED | SIGNATURE_NOT_YET_VALID))
}

pub fn read(bytes: &[u8]) -> Result<Answer> {
    if bytes.len() < 12 || bytes[2] & 0x80 == 0 {
        return Err("Réponse DNS invalide.".into());
    }
    let count = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
    let mut offset = 12;
    for _ in 0..count(4) {
        offset = skip_name(bytes, offset)? + 4;
    }
    let mut errors = Vec::new();
    let mut answer_types = Vec::new();
    for index in 0..count(6) + count(8) + count(10) {
        offset = skip_name(bytes, offset)?;
        if offset + 10 > bytes.len() {
            return Err("Réponse DNS tronquée.".into());
        }
        let kind = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        if index < count(6) { answer_types.push(kind); }
        let length = u16::from_be_bytes([bytes[offset + 8], bytes[offset + 9]]) as usize;
        let data = bytes
            .get(offset + 10..offset + 10 + length)
            .ok_or("Réponse DNS tronquée.")?;
        if kind == 41 {
            let mut i = 0;
            while i + 4 <= data.len() {
                let code = u16::from_be_bytes([data[i], data[i + 1]]);
                let n = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
                if code == 15 && n >= 2 && i + 4 + n <= data.len() {
                    errors.push(u16::from_be_bytes([data[i + 4], data[i + 5]]));
                }
                i += 4 + n;
            }
        }
        offset += 10 + length;
    }
    Ok(Answer {
        rcode: bytes[3] & 15,
        ad: bytes[3] & 0x20 != 0,
        errors,
        answer_types,
    })
}

/// Validity windows (inception, expiration) of the RRSIG records of the
/// answer section, in RFC 4034 serial time. Unbound reports a trust anchor
/// it cannot prime as plain « bogus »: the dates of the signatures the root
/// servers publish right now, read with checking disabled, tell the clock
/// apart from forged data.
pub fn signature_windows(bytes: &[u8]) -> Vec<(u32, u32)> {
    let mut windows = Vec::new();
    if bytes.len() < 12 {
        return windows;
    }
    let count = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
    let mut offset = 12;
    for _ in 0..count(4) {
        match skip_name(bytes, offset) {
            Ok(next) => offset = next + 4,
            Err(_) => return windows,
        }
    }
    for _ in 0..count(6) {
        let Ok(start) = skip_name(bytes, offset) else {
            return windows;
        };
        if start + 10 > bytes.len() {
            return windows;
        }
        let kind = u16::from_be_bytes([bytes[start], bytes[start + 1]]);
        let length = u16::from_be_bytes([bytes[start + 8], bytes[start + 9]]) as usize;
        let Some(data) = bytes.get(start + 10..start + 10 + length) else {
            return windows;
        };
        if kind == 46 && data.len() >= 16 {
            let field =
                |i: usize| u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            windows.push((field(12), field(8)));
        }
        offset = start + 10 + length;
    }
    windows
}

/// Every signature window excludes `now` by more than five minutes: data the
/// servers publish right now cannot all lie outside a correct clock.
pub fn clock_outside(now: u64, windows: &[(u32, u32)]) -> bool {
    let now = now as u32;
    !windows.is_empty()
        && windows.iter().all(|&(inception, expiration)| {
            (inception.wrapping_sub(now) as i32) > 300
                || (now.wrapping_sub(expiration) as i32) > 300
        })
}

fn skip_name(bytes: &[u8], mut offset: usize) -> Result<usize> {
    for _ in 0..128 {
        let byte = *bytes.get(offset).ok_or("Nom DNS tronqué.")?;
        if byte == 0 {
            return Ok(offset + 1);
        }
        if byte & 0xc0 == 0xc0 {
            return Ok(offset + 2);
        }
        offset += 1 + byte as usize;
    }
    Err("Nom DNS invalide.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(flags: [u8; 2], extended: Option<(u16, &[u8])>) -> Vec<u8> {
        let mut bytes = vec![0x44, 0x50, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend([0, 0, 6, 0, 1]);
        if let Some((code, text)) = extended {
            bytes[11] = 1;
            let option = [&code.to_be_bytes()[..], text].concat();
            bytes.extend([0, 0, 41, 16, 0, 0, 0, 0, 0]);
            bytes.extend((option.len() as u16 + 4).to_be_bytes());
            bytes.extend([0, 15]);
            bytes.extend((option.len() as u16).to_be_bytes());
            bytes.extend(option);
        }
        bytes
    }
    #[test]
    fn a_signature_rejected_for_its_dates_names_the_clock() {
        let answer = read(&packet([0x81, 0x82], Some((7, b"signature expired")))).unwrap();
        assert_eq!(
            (answer.rcode, answer.ad, &answer.errors[..]),
            (2, false, &[7][..])
        );
        assert!(clock_rejected(&answer.errors));
        let answer = read(&packet([0x81, 0x82], Some((8, b"")))).unwrap();
        assert!(clock_rejected(&answer.errors));
    }
    #[test]
    fn other_failures_and_clean_answers_do_not_blame_the_clock() {
        let bogus = read(&packet([0x81, 0x82], Some((6, b"bogus")))).unwrap();
        assert_eq!(bogus.errors, [6]);
        assert!(!clock_rejected(&bogus.errors));
        let clean = read(&packet([0x81, 0xa0], None)).unwrap();
        assert!(clean.ad && clean.rcode == 0 && clean.errors.is_empty());
    }
    fn signed(inception: u32, expiration: u32) -> Vec<u8> {
        let mut bytes = vec![0x44, 0x50, 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0];
        bytes.extend([0, 0, 48, 0, 1]);
        bytes.extend([0, 0, 46, 0, 1, 0, 0, 0, 0, 0, 18]);
        bytes.extend([0, 48, 8, 0, 0, 0, 0, 0]);
        bytes.extend(expiration.to_be_bytes());
        bytes.extend(inception.to_be_bytes());
        bytes.extend([0, 0]);
        bytes
    }
    #[test]
    fn signatures_published_now_locate_the_clock() {
        let now = 1_793_000_000u64;
        let fresh = signature_windows(&signed(1_792_000_000, 1_794_000_000));
        assert_eq!(fresh, [(1_792_000_000, 1_794_000_000)]);
        assert!(!clock_outside(now, &fresh));
        assert!(clock_outside(now + 40 * 86400, &fresh));
        assert!(clock_outside(now - 40 * 86400, &fresh));
        // Without a signature nothing can be said about the clock.
        assert!(signature_windows(&packet([0x81, 0x82], None)).is_empty());
        assert!(!clock_outside(now, &[]));
        // One window that contains now clears the clock during a rollover.
        assert!(!clock_outside(
            now,
            &[
                (1_700_000_000, 1_700_100_000),
                (1_792_000_000, 1_794_000_000)
            ]
        ));
    }
    #[test]
    fn truncated_or_non_answers_are_refused() {
        assert!(read(&packet([0x01, 0x20], None)).is_err());
        let mut cut = packet([0x81, 0x82], Some((7, b"x")));
        cut.truncate(cut.len() - 3);
        assert!(read(&cut).is_err());
    }
}
