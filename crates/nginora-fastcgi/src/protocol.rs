//! FastCGI v1.0 wire framing and name-value pair codec.
//!
//! All decoding uses bounds-checked slice operations (zero panics, zero unchecked indexing).

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::FastCgiError;

/// FastCGI protocol version 1.
pub const FCGI_VERSION_1: u8 = 1;

/// Fixed size of a FastCGI record header in bytes.
pub const FCGI_HEADER_LEN: usize = 8;

/// Maximum content length carried in a single FastCGI record (`u16::MAX`).
pub const FCGI_MAX_CONTENT_LEN: usize = u16::MAX as usize;

/// Flag inside `FCGI_BEGIN_REQUEST` instructing the backend to keep the transport open for
/// subsequent requests (`FCGI_KEEP_CONN`).
pub const FCGI_KEEP_CONN: u8 = 1;

/// Maximum length representable in a FastCGI 4-byte name/value length header (`2^31 - 1`).
const FCGI_MAX_NV_LEN: usize = 0x7fff_ffff;

/// Default request ID used for non-multiplexed FastCGI connections (PHP-FPM standard).
pub const DEFAULT_REQUEST_ID: u16 = 1;

/// FastCGI v1 record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RecordType {
    /// `FCGI_BEGIN_REQUEST` (1)
    BeginRequest = 1,
    /// `FCGI_ABORT_REQUEST` (2)
    AbortRequest = 2,
    /// `FCGI_END_REQUEST` (3)
    EndRequest = 3,
    /// `FCGI_PARAMS` (4)
    Params = 4,
    /// `FCGI_STDIN` (5)
    Stdin = 5,
    /// `FCGI_STDOUT` (6)
    Stdout = 6,
    /// `FCGI_STDERR` (7)
    Stderr = 7,
    /// `FCGI_DATA` (8)
    Data = 8,
    /// `FCGI_GET_VALUES` (9)
    GetValues = 9,
    /// `FCGI_GET_VALUES_RESULT` (10)
    GetValuesResult = 10,
    /// `FCGI_UNKNOWN_TYPE` (11)
    UnknownType = 11,
}

impl TryFrom<u8> for RecordType {
    type Error = FastCgiError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::BeginRequest),
            2 => Ok(Self::AbortRequest),
            3 => Ok(Self::EndRequest),
            4 => Ok(Self::Params),
            5 => Ok(Self::Stdin),
            6 => Ok(Self::Stdout),
            7 => Ok(Self::Stderr),
            8 => Ok(Self::Data),
            9 => Ok(Self::GetValues),
            10 => Ok(Self::GetValuesResult),
            11 => Ok(Self::UnknownType),
            other => Err(FastCgiError::Protocol(format!(
                "unknown FastCGI record type: {other}"
            ))),
        }
    }
}

/// FastCGI application role sent in `FCGI_BEGIN_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Role {
    /// Standard HTTP responder role (`FCGI_RESPONDER`).
    Responder = 1,
    /// Access control authorizer role (`FCGI_AUTHORIZER`).
    Authorizer = 2,
    /// Stream filter role (`FCGI_FILTER`).
    Filter = 3,
}

impl TryFrom<u16> for Role {
    type Error = FastCgiError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Responder),
            2 => Ok(Self::Authorizer),
            3 => Ok(Self::Filter),
            other => Err(FastCgiError::Protocol(format!(
                "unknown FastCGI role: {other}"
            ))),
        }
    }
}

/// Protocol status code returned inside `FCGI_END_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtocolStatus {
    /// Normal end of request (`FCGI_REQUEST_COMPLETE`).
    RequestComplete = 0,
    /// Backend rejects multiplexed concurrent requests (`FCGI_CANT_MPX_CONN`).
    CantMpxConn = 1,
    /// Backend exhausted resources (`FCGI_OVERLOADED`).
    Overloaded = 2,
    /// Backend does not implement requested role (`FCGI_UNKNOWN_ROLE`).
    UnknownRole = 3,
}

impl TryFrom<u8> for ProtocolStatus {
    type Error = FastCgiError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::RequestComplete),
            1 => Ok(Self::CantMpxConn),
            2 => Ok(Self::Overloaded),
            3 => Ok(Self::UnknownRole),
            other => Err(FastCgiError::Protocol(format!(
                "unknown FastCGI protocol status: {other}"
            ))),
        }
    }
}

/// Decoded 8-byte FastCGI record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Protocol version (must be [`FCGI_VERSION_1`]).
    pub version: u8,
    /// FastCGI record type.
    pub record_type: RecordType,
    /// Request identifier (`1` for standard non-multiplexed connections).
    pub request_id: u16,
    /// Payload length in bytes (`0..=65535`).
    pub content_length: u16,
    /// Trailing alignment padding length in bytes (`0..=255`).
    pub padding_length: u8,
}

impl RecordHeader {
    /// Constructs a v1 [`RecordHeader`] with zero padding.
    #[must_use]
    pub const fn new(record_type: RecordType, request_id: u16, content_length: u16) -> Self {
        Self {
            version: FCGI_VERSION_1,
            record_type,
            request_id,
            content_length,
            padding_length: 0,
        }
    }

    /// Encodes this header into a stack-allocated 8-byte big-endian array (zero heap allocation).
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; FCGI_HEADER_LEN] {
        let [req_hi, req_lo] = self.request_id.to_be_bytes();
        let [len_hi, len_lo] = self.content_length.to_be_bytes();
        [
            self.version,
            self.record_type as u8,
            req_hi,
            req_lo,
            len_hi,
            len_lo,
            self.padding_length,
            0,
        ]
    }

    /// Encodes this header as 8 big-endian bytes into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.reserve(FCGI_HEADER_LEN);
        dst.put_slice(&self.to_bytes());
    }

    /// Decodes an 8-byte FastCGI record header using checked slice access.
    pub fn decode(buf: &[u8]) -> Result<Self, FastCgiError> {
        let [
            version,
            raw_type,
            req_hi,
            req_lo,
            len_hi,
            len_lo,
            padding_length,
            _reserved,
        ] = buf
            .get(..FCGI_HEADER_LEN)
            .and_then(|s| <[u8; FCGI_HEADER_LEN]>::try_from(s).ok())
            .ok_or_else(|| {
                FastCgiError::Protocol(format!(
                    "truncated FastCGI record header: expected {FCGI_HEADER_LEN} bytes, got {}",
                    buf.len()
                ))
            })?;

        if version != FCGI_VERSION_1 {
            return Err(FastCgiError::Protocol(format!(
                "unsupported FastCGI protocol version: {version}"
            )));
        }

        let record_type = RecordType::try_from(raw_type)?;
        let request_id = u16::from_be_bytes([req_hi, req_lo]);
        let content_length = u16::from_be_bytes([len_hi, len_lo]);

        Ok(Self {
            version,
            record_type,
            request_id,
            content_length,
            padding_length,
        })
    }
}

/// 8-byte payload of an `FCGI_BEGIN_REQUEST` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeginRequestBody {
    /// Target FastCGI role (typically [`Role::Responder`]).
    pub role: Role,
    /// Bitflags (bit 0 = [`FCGI_KEEP_CONN`]).
    pub flags: u8,
}

impl BeginRequestBody {
    /// Encodes the 8-byte `FCGI_BEGIN_REQUEST` body.
    #[must_use]
    pub const fn encode(self) -> [u8; 8] {
        let [role_hi, role_lo] = (self.role as u16).to_be_bytes();
        [role_hi, role_lo, self.flags, 0, 0, 0, 0, 0]
    }

    /// Decodes an 8-byte `FCGI_BEGIN_REQUEST` body.
    pub fn decode(buf: &[u8]) -> Result<Self, FastCgiError> {
        let [role_hi, role_lo, flags, _, _, _, _, _] = buf
            .get(..8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .ok_or_else(|| {
                FastCgiError::Protocol(format!(
                    "invalid FCGI_BEGIN_REQUEST body length: {}",
                    buf.len()
                ))
            })?;
        let role = Role::try_from(u16::from_be_bytes([role_hi, role_lo]))?;
        Ok(Self { role, flags })
    }
}

/// 8-byte payload of an `FCGI_END_REQUEST` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRequestBody {
    /// Application-specific exit status code.
    pub app_status: u32,
    /// Protocol-level completion status.
    pub protocol_status: ProtocolStatus,
}

impl EndRequestBody {
    /// Encodes the 8-byte `FCGI_END_REQUEST` body.
    #[must_use]
    pub const fn encode(self) -> [u8; 8] {
        let [a0, a1, a2, a3] = self.app_status.to_be_bytes();
        [a0, a1, a2, a3, self.protocol_status as u8, 0, 0, 0]
    }

    /// Decodes an 8-byte `FCGI_END_REQUEST` body.
    pub fn decode(buf: &[u8]) -> Result<Self, FastCgiError> {
        let [a0, a1, a2, a3, raw_status, _, _, _] = buf
            .get(..8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .ok_or_else(|| {
                FastCgiError::Protocol(format!(
                    "invalid FCGI_END_REQUEST body length: {}",
                    buf.len()
                ))
            })?;
        let app_status = u32::from_be_bytes([a0, a1, a2, a3]);
        let protocol_status = ProtocolStatus::try_from(raw_status)?;
        Ok(Self {
            app_status,
            protocol_status,
        })
    }
}

/// Complete decoded FastCGI record (header + content payload, padding stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Decoded 8-byte header.
    pub header: RecordHeader,
    /// Record payload bytes (`content.len() == header.content_length as usize`).
    pub content: Bytes,
}

/// Computes 8-byte alignment padding for a given content length.
#[inline]
pub(crate) const fn padding_for(len: usize) -> u8 {
    ((8 - (len % 8)) % 8) as u8
}

/// Writes a single FastCGI record with optional 8-byte alignment padding.
pub fn write_record(
    dst: &mut BytesMut,
    record_type: RecordType,
    request_id: u16,
    content: &[u8],
) -> Result<(), FastCgiError> {
    let content_len = u16::try_from(content.len()).map_err(|_| {
        FastCgiError::Protocol(format!(
            "record content length {} exceeds u16::MAX",
            content.len()
        ))
    })?;
    let padding_length = padding_for(content.len());
    let header = RecordHeader {
        version: FCGI_VERSION_1,
        record_type,
        request_id,
        content_length: content_len,
        padding_length,
    };
    dst.reserve(FCGI_HEADER_LEN + content.len() + usize::from(padding_length));
    header.encode(dst);
    dst.put_slice(content);
    if padding_length > 0 {
        let zeros = [0u8; 8];
        if let Some(pad) = zeros.get(..usize::from(padding_length)) {
            dst.put_slice(pad);
        }
    }
    Ok(())
}

/// Writes an `FCGI_BEGIN_REQUEST` record into `dst`.
pub fn write_begin_request(dst: &mut BytesMut, request_id: u16, role: Role, keep_conn: bool) {
    let body = BeginRequestBody {
        role,
        flags: if keep_conn { FCGI_KEEP_CONN } else { 0 },
    };
    let header = RecordHeader::new(RecordType::BeginRequest, request_id, 8);
    dst.reserve(FCGI_HEADER_LEN + 8);
    header.encode(dst);
    dst.put_slice(&body.encode());
}

/// Writes an empty (0-length) stream terminator record (e.g. end of `FCGI_PARAMS` or `FCGI_STDIN`).
pub fn write_empty_record(dst: &mut BytesMut, record_type: RecordType, request_id: u16) {
    let header = RecordHeader::new(record_type, request_id, 0);
    header.encode(dst);
}

/// Writes an arbitrary-length payload as one or more FastCGI stream records (`FCGI_PARAMS`,
/// `FCGI_STDIN`, `FCGI_STDOUT`, `FCGI_STDERR`, `FCGI_DATA`), splitting at `65535`-byte boundaries.
///
/// If `terminate` is `true`, appends a zero-length record to signal end-of-stream.
pub fn write_stream_records(
    dst: &mut BytesMut,
    record_type: RecordType,
    request_id: u16,
    payload: &[u8],
    terminate: bool,
) {
    for chunk in payload.chunks(FCGI_MAX_CONTENT_LEN) {
        let content_len = chunk.len() as u16;
        let padding_length = padding_for(chunk.len());
        let header = RecordHeader {
            version: FCGI_VERSION_1,
            record_type,
            request_id,
            content_length: content_len,
            padding_length,
        };
        dst.reserve(FCGI_HEADER_LEN + chunk.len() + usize::from(padding_length));
        header.encode(dst);
        dst.put_slice(chunk);
        if padding_length > 0 {
            let zeros = [0u8; 8];
            if let Some(pad) = zeros.get(..usize::from(padding_length)) {
                dst.put_slice(pad);
            }
        }
    }
    if terminate {
        write_empty_record(dst, record_type, request_id);
    }
}

/// Writes an empty (0-length) FastCGI stream terminator record directly to an async writer.
pub async fn write_empty_record_async<W>(
    writer: &mut W,
    record_type: RecordType,
    request_id: u16,
) -> Result<(), FastCgiError>
where
    W: AsyncWrite + Unpin,
{
    let header = RecordHeader::new(record_type, request_id, 0).to_bytes();
    writer.write_all(&header).await?;
    Ok(())
}

/// Streams an arbitrary-length payload directly to an async writer as `<= 65,535`-byte FastCGI
/// records (`FCGI_STDIN`, `FCGI_PARAMS`, `FCGI_DATA`, etc.) without copying the payload into an
/// intermediate framing buffer.
///
/// If `terminate` is `true`, appends a zero-length terminator record.
pub async fn write_stream_records_async<W>(
    writer: &mut W,
    record_type: RecordType,
    request_id: u16,
    payload: &[u8],
    terminate: bool,
) -> Result<(), FastCgiError>
where
    W: AsyncWrite + Unpin,
{
    let zeros = [0u8; 8];
    for chunk in payload.chunks(FCGI_MAX_CONTENT_LEN) {
        let content_length = chunk.len() as u16;
        let padding_length = padding_for(chunk.len());
        let header = RecordHeader {
            version: FCGI_VERSION_1,
            record_type,
            request_id,
            content_length,
            padding_length,
        }
        .to_bytes();
        writer.write_all(&header).await?;
        writer.write_all(chunk).await?;
        if padding_length > 0
            && let Some(pad) = zeros.get(..usize::from(padding_length))
        {
            writer.write_all(pad).await?;
        }
    }
    if terminate {
        write_empty_record_async(writer, record_type, request_id).await?;
    }
    Ok(())
}

/// Encodes a FastCGI variable-length integer (1 byte if `< 128`, 4 bytes big-endian with MSB set
/// otherwise).
fn encode_nv_len(len: usize, dst: &mut BytesMut) -> Result<(), FastCgiError> {
    if len > FCGI_MAX_NV_LEN {
        return Err(FastCgiError::ParamTooLarge(len));
    }
    if len < 128 {
        dst.put_u8(len as u8);
    } else {
        let encoded = (len as u32) | 0x8000_0000;
        dst.put_u32(encoded);
    }
    Ok(())
}

/// Decodes a FastCGI variable-length integer from `buf`, returning `(length, remaining_slice)`.
fn decode_nv_len(buf: &[u8]) -> Result<(usize, &[u8]), FastCgiError> {
    let first = *buf.first().ok_or_else(|| {
        FastCgiError::Protocol("unexpected EOF while decoding FastCGI name-value length".to_owned())
    })?;
    if first & 0x80 == 0 {
        let rest = buf.get(1..).unwrap_or_default();
        Ok((usize::from(first), rest))
    } else {
        let bytes = buf
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or_else(|| {
                FastCgiError::Protocol(
                    "truncated 4-byte FastCGI name-value length field".to_owned(),
                )
            })?;
        let len = (u32::from_be_bytes(bytes) & 0x7fff_ffff) as usize;
        let rest = buf.get(4..).unwrap_or_default();
        Ok((len, rest))
    }
}

/// Encodes a single FastCGI name-value pair into `dst` per FastCGI Specification §3.4.
///
/// Rejects embedded NUL (`\0`) bytes in either `name` or `value` to prevent C-string truncation
/// in PHP-FPM / CGI backends (`NGN-SEC-045`).
pub fn encode_name_value(
    name: &[u8],
    value: &[u8],
    dst: &mut BytesMut,
) -> Result<(), FastCgiError> {
    if name.contains(&0) || value.contains(&0) {
        return Err(FastCgiError::InvalidParam(
            "FastCGI parameter name or value contains NUL byte".to_owned(),
        ));
    }
    dst.reserve(8 + name.len() + value.len());
    encode_nv_len(name.len(), dst)?;
    encode_nv_len(value.len(), dst)?;
    dst.put_slice(name);
    dst.put_slice(value);
    Ok(())
}

/// Decodes all FastCGI name-value pairs from a concatenated `FCGI_PARAMS` payload using checked
/// slicing (zero panics on malformed or truncated inputs).
pub fn decode_name_value_pairs(mut buf: &[u8]) -> Result<Vec<(Bytes, Bytes)>, FastCgiError> {
    let mut pairs = Vec::new();
    while !buf.is_empty() {
        let (name_len, after_name_len) = decode_nv_len(buf)?;
        let (value_len, after_lens) = decode_nv_len(after_name_len)?;
        let total = name_len.checked_add(value_len).ok_or_else(|| {
            FastCgiError::Protocol("FastCGI name-value length arithmetic overflow".to_owned())
        })?;
        if after_lens.len() < total {
            return Err(FastCgiError::Protocol(format!(
                "truncated FastCGI name-value pair: need {total} bytes, have {}",
                after_lens.len()
            )));
        }
        let (name_bytes, after_name) = after_lens
            .split_at_checked(name_len)
            .ok_or_else(|| FastCgiError::Protocol("truncated FastCGI parameter name".to_owned()))?;
        let (value_bytes, remaining) = after_name.split_at_checked(value_len).ok_or_else(|| {
            FastCgiError::Protocol("truncated FastCGI parameter value".to_owned())
        })?;
        pairs.push((
            Bytes::copy_from_slice(name_bytes),
            Bytes::copy_from_slice(value_bytes),
        ));
        buf = remaining;
    }
    Ok(pairs)
}

/// Encodes an iterator of `(name, value)` parameters into chunked `FCGI_PARAMS` records followed
/// by the mandatory empty `FCGI_PARAMS` terminator record.
pub fn write_params_records<'a, I>(
    dst: &mut BytesMut,
    request_id: u16,
    params: I,
) -> Result<(), FastCgiError>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut encoded = BytesMut::with_capacity(512);
    for (name, value) in params {
        encode_name_value(name, value, &mut encoded)?;
    }
    write_stream_records(dst, RecordType::Params, request_id, &encoded, true);
    Ok(())
}

/// Reads a single complete FastCGI record asynchronously from `reader`, stripping any trailing
/// alignment padding bytes.
pub async fn read_record<R>(reader: &mut R) -> Result<Record, FastCgiError>
where
    R: AsyncRead + Unpin,
{
    let mut header_buf = [0u8; FCGI_HEADER_LEN];
    reader.read_exact(&mut header_buf).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            FastCgiError::Protocol("unexpected EOF reading FastCGI record header".to_owned())
        } else {
            FastCgiError::Io(err)
        }
    })?;

    let header = RecordHeader::decode(&header_buf)?;

    let content_len = usize::from(header.content_length);
    let content = if content_len == 0 {
        Bytes::new()
    } else {
        let mut buf = BytesMut::zeroed(content_len);
        reader.read_exact(&mut buf).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                FastCgiError::Protocol(format!(
                    "unexpected EOF reading FastCGI record payload ({content_len} bytes)"
                ))
            } else {
                FastCgiError::Io(err)
            }
        })?;
        buf.freeze()
    };

    if header.padding_length > 0 {
        let mut pad = [0u8; 255];
        if let Some(pad_slice) = pad.get_mut(..usize::from(header.padding_length)) {
            reader.read_exact(pad_slice).await.map_err(|err| {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    FastCgiError::Protocol(
                        "unexpected EOF reading FastCGI record padding".to_owned(),
                    )
                } else {
                    FastCgiError::Io(err)
                }
            })?;
        }
    }

    Ok(Record { header, content })
}
