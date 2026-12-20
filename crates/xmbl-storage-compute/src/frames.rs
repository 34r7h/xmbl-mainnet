//! The frame codec of the shard and compute stream protocols — port of `packages/storage-compute/src/stream-frames.js`.
//!
//! A frame is a 4-byte big-endian length and that many bytes; one frame never exceeds [`MAX_FRAME`]. A request is
//! one JSON frame (a shard put adds a second frame, the bytes), the writer then closes its write side; the reply is
//! one JSON frame (a shard get adds the bytes), then the server closes. The sync half here ([`encode_frame`],
//! [`FrameDecoder`]) needs nothing; the async half (feature `net`) reads and writes `futures::io` streams.

/// One frame never exceeds 64 MiB.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// The frame for `body`: its length (u32 big-endian) and the bytes. Errors with the JS words past [`MAX_FRAME`].
pub fn encode_frame(body: &[u8]) -> Result<Vec<u8>, String> {
    check_len(body.len())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn check_len(n: usize) -> Result<(), String> {
    if n > MAX_FRAME {
        return Err(format!("frame of {n} bytes exceeds MAX_FRAME {MAX_FRAME}"));
    }
    Ok(())
}

/// Splits a byte stream into frames, as `readFrames` does: feed chunks with [`FrameDecoder::push`], call
/// [`FrameDecoder::finish`] at end of stream.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    max: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        FrameDecoder::new(MAX_FRAME)
    }
}

impl FrameDecoder {
    pub fn new(max: usize) -> Self {
        FrameDecoder {
            buf: Vec::new(),
            max,
        }
    }

    /// Add `chunk`; returns every frame now complete.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut at = 0;
        while self.buf.len() - at >= 4 {
            let len =
                u32::from_be_bytes(self.buf[at..at + 4].try_into().expect("4 bytes")) as usize;
            if len > self.max {
                return Err(format!(
                    "incoming frame of {len} bytes exceeds limit {}",
                    self.max
                ));
            }
            if self.buf.len() - at < 4 + len {
                break;
            }
            out.push(self.buf[at + 4..at + 4 + len].to_vec());
            at += 4 + len;
        }
        self.buf.drain(..at);
        Ok(out)
    }

    /// The stream ended: an error when a frame was cut short.
    pub fn finish(&self) -> Result<(), String> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "stream ended mid-frame ({} stray bytes)",
                self.buf.len()
            ))
        }
    }
}

#[cfg(feature = "net")]
pub use io::*;

#[cfg(feature = "net")]
mod io {
    use super::{check_len, MAX_FRAME};
    use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use serde_json::Value;

    /// Write one frame.
    pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<(), String> {
        check_len(body.len())?;
        w.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .map_err(|e| e.to_string())?;
        for slice in body.chunks(256 * 1024) {
            w.write_all(slice).await.map_err(|e| e.to_string())?;
        }
        w.flush().await.map_err(|e| e.to_string())
    }

    /// Write one JSON frame.
    pub async fn write_json<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) -> Result<(), String> {
        write_frame(w, v.to_string().as_bytes()).await
    }

    /// Read one frame. The JS errors: a stream that closed first, a frame past the limit, a frame cut short.
    pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, String> {
        read_frame_max(r, MAX_FRAME).await
    }

    /// [`read_frame`] with a smaller limit.
    pub async fn read_frame_max<R: AsyncRead + Unpin>(
        r: &mut R,
        max: usize,
    ) -> Result<Vec<u8>, String> {
        let mut head = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            let n = r.read(&mut head[got..]).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err(if got == 0 {
                    "stream closed before the expected frame".into()
                } else {
                    format!("stream ended mid-frame ({got} stray bytes)")
                });
            }
            got += n;
        }
        let len = u32::from_be_bytes(head) as usize;
        if len > max {
            return Err(format!("incoming frame of {len} bytes exceeds limit {max}"));
        }
        let mut body = vec![0u8; len];
        let mut at = 0;
        while at < len {
            let n = r.read(&mut body[at..]).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err(format!("stream ended mid-frame ({} stray bytes)", 4 + at));
            }
            at += n;
        }
        Ok(body)
    }

    /// Read one JSON frame.
    pub async fn read_json<R: AsyncRead + Unpin>(r: &mut R) -> Result<Value, String> {
        let b = read_frame(r).await?;
        serde_json::from_slice(&b).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip_split_anywhere() {
        let mut wire = encode_frame(b"{\"op\":\"stat\"}").unwrap();
        wire.extend(encode_frame(&[7u8; 1000]).unwrap());
        wire.extend(encode_frame(b"").unwrap());
        for cut in 0..wire.len() {
            let mut d = FrameDecoder::default();
            let mut frames = d.push(&wire[..cut]).unwrap();
            frames.extend(d.push(&wire[cut..]).unwrap());
            assert_eq!(frames.len(), 3);
            assert_eq!(frames[1], vec![7u8; 1000]);
            assert!(frames[2].is_empty());
            d.finish().unwrap();
        }
    }
    #[test]
    fn limits_and_stray_bytes() {
        let mut d = FrameDecoder::new(10);
        assert_eq!(
            d.push(&11u32.to_be_bytes()).unwrap_err(),
            "incoming frame of 11 bytes exceeds limit 10"
        );
        let mut d = FrameDecoder::default();
        d.push(&[0, 0, 0, 5, 1]).unwrap();
        assert_eq!(
            d.finish().unwrap_err(),
            "stream ended mid-frame (5 stray bytes)"
        );
    }
}
