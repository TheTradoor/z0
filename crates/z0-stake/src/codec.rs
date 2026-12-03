use crate::StakeError;

/// Bounded callers supply a complete opening, statement or transport slice.
/// The same length-prefixed framing as `z0-relation`.
pub(crate) struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub(crate) fn field(&mut self) -> Result<&'a [u8], StakeError> {
        let prefix: [u8; 4] = self
            .remaining
            .get(..4)
            .ok_or(StakeError::InvalidEncoding)?
            .try_into()
            .map_err(|_| StakeError::InvalidEncoding)?;
        let length = usize::try_from(u32::from_be_bytes(prefix))
            .map_err(|_| StakeError::InvalidEncoding)?;
        let rest = &self.remaining[4..];
        let value = rest.get(..length).ok_or(StakeError::InvalidEncoding)?;
        self.remaining = &rest[length..];
        Ok(value)
    }

    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N], StakeError> {
        self.field()?
            .try_into()
            .map_err(|_| StakeError::InvalidEncoding)
    }

    /// Consume one field of exactly `length` bytes without copying it.
    /// Skip one framed field that must be exactly `length` bytes.
    pub(crate) fn skip_field(&mut self, length: usize) -> Result<(), StakeError> {
        if self.field()?.len() != length {
            return Err(StakeError::UnsupportedEncoding);
        }
        Ok(())
    }

    pub(crate) fn skip(&mut self, length: usize) -> Result<(), StakeError> {
        if self.field()?.len() != length {
            return Err(StakeError::InvalidEncoding);
        }
        Ok(())
    }

    pub(crate) fn u16(&mut self) -> Result<u16, StakeError> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, StakeError> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, StakeError> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn finish(self) -> Result<(), StakeError> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(StakeError::InvalidEncoding)
        }
    }
}
