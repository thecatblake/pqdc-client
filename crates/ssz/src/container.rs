//! Shared wire format of containers and of sequences of variable-size
//! elements: fixed-size parts inline, variable-size parts behind offsets.

use crate::{Error, Ssz, BYTES_PER_LENGTH_OFFSET};

/// Encoded size of a container with these field sizes, or `None` if any
/// field is variable-size.
pub const fn sum_fixed_sizes(sizes: &[Option<usize>]) -> Option<usize> {
    let mut total = 0;
    let mut i = 0;
    while i < sizes.len() {
        match sizes[i] {
            Some(size) => total += size,
            None => return None,
        }
        i += 1;
    }
    Some(total)
}

/// Length of the fixed part: each fixed-size field inline, an offset for
/// each variable-size one.
pub const fn fixed_part_len(sizes: &[Option<usize>]) -> usize {
    let mut total = 0;
    let mut i = 0;
    while i < sizes.len() {
        total += match sizes[i] {
            Some(size) => size,
            None => BYTES_PER_LENGTH_OFFSET,
        };
        i += 1;
    }
    total
}

pub struct ContainerEncoder {
    fixed_part_len: usize,
    fixed: Vec<u8>,
    variable: Vec<u8>,
}

impl ContainerEncoder {
    pub fn new(fixed_part_len: usize) -> Self {
        Self { fixed_part_len, fixed: Vec::with_capacity(fixed_part_len), variable: Vec::new() }
    }

    pub fn field<T: Ssz>(&mut self, value: &T) {
        if T::FIXED_SIZE.is_some() {
            value.ssz_append(&mut self.fixed);
        } else {
            let offset = u32::try_from(self.fixed_part_len + self.variable.len())
                .expect("ssz value over 4 GiB");
            self.fixed.extend_from_slice(&offset.to_le_bytes());
            value.ssz_append(&mut self.variable);
        }
    }

    pub fn finish(self, out: &mut Vec<u8>) {
        debug_assert_eq!(self.fixed.len(), self.fixed_part_len);
        out.extend_from_slice(&self.fixed);
        out.extend_from_slice(&self.variable);
    }
}

pub struct ContainerDecoder<'a> {
    /// The byte range of each field, in declaration order.
    spans: std::vec::IntoIter<&'a [u8]>,
}

impl<'a> ContainerDecoder<'a> {
    pub fn new(bytes: &'a [u8], sizes: &[Option<usize>]) -> Result<Self, Error> {
        let fixed_len = fixed_part_len(sizes);
        if bytes.len() < fixed_len {
            return Err(Error::InvalidLength { expected: fixed_len, actual: bytes.len() });
        }

        // First pass: fixed fields and the offsets of variable ones.
        let mut spans: Vec<Option<&'a [u8]>> = Vec::with_capacity(sizes.len());
        let mut offsets: Vec<(usize, usize)> = Vec::new(); // (field position, offset)
        let mut cursor = 0;
        for (position, size) in sizes.iter().enumerate() {
            match size {
                Some(size) => {
                    spans.push(Some(&bytes[cursor..cursor + size]));
                    cursor += size;
                }
                None => {
                    offsets.push((position, read_offset(&bytes[cursor..])));
                    spans.push(None);
                    cursor += BYTES_PER_LENGTH_OFFSET;
                }
            }
        }

        if offsets.is_empty() {
            if bytes.len() != fixed_len {
                return Err(Error::InvalidLength { expected: fixed_len, actual: bytes.len() });
            }
        } else {
            // The first payload starts right after the fixed part, each next
            // one where the previous ends, the last one at the end.
            if offsets[0].1 != fixed_len {
                return Err(Error::InvalidOffset);
            }
            for i in 0..offsets.len() {
                let (position, start) = offsets[i];
                let end = offsets.get(i + 1).map_or(bytes.len(), |next| next.1);
                if start > end || end > bytes.len() {
                    return Err(Error::InvalidOffset);
                }
                spans[position] = Some(&bytes[start..end]);
            }
        }

        let spans: Vec<&'a [u8]> = spans.into_iter().map(|span| span.expect("filled")).collect();
        Ok(Self { spans: spans.into_iter() })
    }

    pub fn field<T: Ssz>(&mut self) -> Result<T, Error> {
        T::from_ssz_bytes(self.spans.next().expect("one span per field"))
    }
}

fn read_offset(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes[..BYTES_PER_LENGTH_OFFSET].try_into().expect("4 bytes")) as usize
}

/// Encode a sequence of elements, with offsets when they are variable-size.
pub(crate) fn encode_sequence<T: Ssz>(items: &[T], out: &mut Vec<u8>) {
    if T::FIXED_SIZE.is_some() {
        for item in items {
            item.ssz_append(out);
        }
    } else {
        let mut encoder = ContainerEncoder::new(items.len() * BYTES_PER_LENGTH_OFFSET);
        for item in items {
            encoder.field(item);
        }
        encoder.finish(out);
    }
}

/// Decode a sequence of elements of unknown count.
pub(crate) fn decode_sequence<T: Ssz>(bytes: &[u8]) -> Result<Vec<T>, Error> {
    match T::FIXED_SIZE {
        Some(size) => {
            if size == 0 || bytes.len() % size != 0 {
                return Err(Error::InvalidLength { expected: size, actual: bytes.len() });
            }
            bytes.chunks(size).map(T::from_ssz_bytes).collect()
        }
        None => {
            if bytes.is_empty() {
                return Ok(Vec::new());
            }
            if bytes.len() < BYTES_PER_LENGTH_OFFSET {
                return Err(Error::InvalidOffset);
            }
            // The first offset marks the end of the offset table.
            let first = read_offset(bytes);
            if first % BYTES_PER_LENGTH_OFFSET != 0 || first == 0 || first > bytes.len() {
                return Err(Error::InvalidOffset);
            }
            let count = first / BYTES_PER_LENGTH_OFFSET;
            let sizes = vec![None; count];
            let mut decoder = ContainerDecoder::new(bytes, &sizes)?;
            (0..count).map(|_| decoder.field::<T>()).collect()
        }
    }
}
