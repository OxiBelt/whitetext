use super::*;

#[test]
fn levels() {
    let options = EncodeOptions::new();
    for (coding, valid, invalid) in [
        (ContentCoding::Gzip, 0..=9, [-1, 10]),
        (ContentCoding::Deflate, 0..=9, [-1, 10]),
        (ContentCoding::Brotli, 0..=11, [-1, 12]),
        (ContentCoding::Zstd, 1..=19, [0, 20]),
    ] {
        for level in valid {
            let changed = options.level(coding, level).unwrap();
            let default = match coding {
                ContentCoding::Brotli => 5,
                ContentCoding::Zstd => 3,
                _ => 6,
            };
            assert_eq!(changed == options, level == default, "{coding} {level}");
        }
        for level in invalid {
            let error = options.level(coding, level).unwrap_err();
            let text = alloc::format!("{coding} has no level {level}");
            assert_eq!(alloc::format!("{error}"), text);
        }
    }
    assert!(options.level(ContentCoding::Zstd, -5).is_ok());
}

/// RFC 9659 §3: no frame of the `zstd` coding needs more than 8 MB,
/// whether the encoder knows the length of the content or not.
#[cfg(feature = "zstd")]
#[test]
fn zstd_windows_are_at_most_8_mb() {
    let data = alloc::vec![b'a'; (9 << 20) + 5];
    // What the header says depends on the level and on whether all of the
    // content is there when it is written, not on how much follows a flush.
    for (level, flush, len) in [
        (-5, true, 9),
        (1, false, data.len()),
        (3, false, data.len()),
        (3, true, data.len()),
        (9, true, 9),
        (17, true, 9),
        (19, true, 9),
        (19, false, 9),
    ] {
        let options = EncodeOptions::new().level(ContentCoding::Zstd, level);
        let mut encoder = Encoder::new(ContentCoding::Zstd, &options.unwrap()).unwrap();
        let mut frame = Vec::new();
        encoder.encode(&data[..5], &mut frame);
        if flush {
            encoder.flush(&mut frame);
        }
        encoder.encode(&data[5..len], &mut frame);
        encoder.finish(&mut frame);
        assert!(window(&frame) <= 8 << 20, "level {level}, flush {flush}");
    }
}

/// The window that a frame needs (RFC 8878 §3.1.1.1).
#[cfg(feature = "zstd")]
pub(crate) fn window(frame: &[u8]) -> u64 {
    assert_eq!(frame[..4], [0x28, 0xb5, 0x2f, 0xfd]);
    let descriptor = frame[4];
    if descriptor & 0x20 == 0 {
        let base = 1 << (10 + (frame[5] >> 3));
        return base + base / 8 * u64::from(frame[5] & 7);
    }
    // A single segment: the window is the content.
    let len = [1, 2, 4, 8][usize::from(descriptor >> 6)];
    let mut size = [0; 8];
    size[..len].copy_from_slice(&frame[5..5 + len]);
    u64::from_le_bytes(size) + if len == 2 { 256 } else { 0 }
}
