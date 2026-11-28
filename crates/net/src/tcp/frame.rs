use core::{
    pin::Pin,
    task::{Context, Poll, ready},
};
use std::{future::poll_fn, io};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_io::{AsyncRead, AsyncWrite};

/// Reads 2-byte big-endian length-prefixed DNS frames from an [`AsyncRead`] stream.
///
/// All progress on a partially received frame is kept in an internal buffer, so every method is
/// cancellation-safe. The buffer only grows as bytes arrive: a peer announcing a 64 KiB frame and
/// then stalling does not pin 64 KiB.
#[derive(Debug)]
pub struct FrameReader<R> {
    rd: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Wraps an [`AsyncRead`] stream in a buffered DNS frame reader.
    pub fn new(rd: R) -> Self {
        Self {
            rd,
            buf: BytesMut::new(),
        }
    }

    /// Returns `true` if no unread bytes are currently buffered in user space.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Waits until at least one byte is buffered, returning `Ok(false)` on clean EOF.
    pub async fn wait(&mut self) -> io::Result<bool> {
        poll_fn(|cx| self.poll_wait(cx)).await
    }

    /// Polls until at least one byte is buffered, returning `Ok(false)` on clean EOF.
    pub fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.buf.is_empty() {
            ready!(self.poll_fill(cx))?;
        }
        Poll::Ready(Ok(!self.buf.is_empty()))
    }

    /// Reads the next complete length-prefixed DNS frame.
    pub async fn read(&mut self) -> io::Result<Bytes> {
        poll_fn(|cx| self.poll_read(cx)).await
    }

    /// Polls for the next complete length-prefixed DNS frame.
    ///
    /// Reaching EOF before a complete frame, even at a frame boundary, is an
    /// [`io::ErrorKind::UnexpectedEof`] error. Use [`Self::poll_wait`] to detect a clean EOF.
    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        loop {
            if let Some(&[hi, lo]) = self.buf.get(..2) {
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                if len == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty DNS message",
                    )));
                }
                if self.buf.len() >= 2 + len {
                    self.buf.advance(2);
                    return Poll::Ready(Ok(self.buf.split_to(len).freeze()));
                }
            }
            if ready!(self.poll_fill(cx))? == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
        }
    }

    /// Reads once from the stream into the buffer, returning the number of bytes read.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let filled = self.buf.len();
        self.buf.resize(filled + READ_CHUNK_SIZE, 0);
        let result = Pin::new(&mut self.rd).poll_read(cx, &mut self.buf[filled..]);
        let read = match result {
            Poll::Ready(Ok(read)) => read,
            _ => 0,
        };
        self.buf.truncate(filled + read);
        result
    }
}

/// How many bytes [`FrameReader`] reads from the stream at a time.
const READ_CHUNK_SIZE: usize = 4096;

/// Writes 2-byte big-endian length-prefixed DNS frames to an [`AsyncWrite`] stream.
///
/// Frames are buffered by [`Self::feed`] and written by [`Self::flush`]. Bytes accepted by the
/// stream are removed from the buffer immediately, so a cancelled flush can be resumed without
/// duplicating data.
#[derive(Debug)]
pub struct FrameWriter<W> {
    wr: W,
    buf: BytesMut,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    /// Wraps an [`AsyncWrite`] stream in a buffered DNS frame writer.
    pub fn new(wr: W) -> Self {
        Self {
            wr,
            buf: BytesMut::new(),
        }
    }

    /// Returns `true` if all fed frames have been written to the underlying stream.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Buffers a length-prefixed DNS message to be sent on the next [`Self::flush`].
    pub fn feed(&mut self, bytes: &[u8]) -> io::Result<()> {
        let len = u16::try_from(bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS message exceeds maximum TCP length",
            )
        })?;
        self.buf.reserve(2 + bytes.len());
        self.buf.put_u16(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes all buffered frames to the underlying stream and flushes it.
    pub async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Polls to write all buffered frames to the underlying stream and flush it.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.buf.is_empty() {
            let written = ready!(Pin::new(&mut self.wr).poll_write(cx, &self.buf))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.buf.advance(written);
        }
        Pin::new(&mut self.wr).poll_flush(cx)
    }

    /// Closes the underlying write stream, without writing buffered frames.
    pub async fn close(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_close(cx)).await
    }

    /// Polls to close the underlying write stream, without writing buffered frames.
    pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wr).poll_close(cx)
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use std::io;

    use tokio::io::{AsyncWriteExt, duplex};

    use super::{FrameReader, FrameWriter};
    use crate::runtime::{DnsTcpStream, iocompat::AsyncIoTokioAsStd};

    #[tokio::test]
    async fn round_trip_pipelined_and_eof() {
        let (client, server) = duplex(128);
        let (_client_rd, mut client_wr) = AsyncIoTokioAsStd(client).framed();
        let (mut server_rd, _server_wr) = AsyncIoTokioAsStd(server).framed();

        client_wr.feed(b"first").unwrap();
        client_wr.feed(b"second").unwrap();
        client_wr.flush().await.unwrap();
        client_wr.close().await.unwrap();

        assert!(server_rd.is_empty());
        assert!(server_rd.wait().await.unwrap());
        assert!(!server_rd.is_empty());
        assert_eq!(&server_rd.read().await.unwrap()[..], b"first");
        assert!(!server_rd.is_empty());
        assert_eq!(&server_rd.read().await.unwrap()[..], b"second");
        assert!(server_rd.is_empty());
        assert!(!server_rd.wait().await.unwrap());
    }

    #[tokio::test]
    async fn rejects_empty_truncated_and_oversized_frames() {
        let mut empty_rd = FrameReader::new(&[0u8, 0][..]);
        assert_eq!(
            empty_rd.read().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut sink_wr = FrameWriter::new(Vec::new());
        let oversized = vec![0u8; usize::from(u16::MAX) + 1];
        assert_eq!(
            sink_wr.feed(&oversized).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let header = 4u16.to_be_bytes();
        let mut truncated_rd = FrameReader::new(&header[..]);
        assert_eq!(
            truncated_rd.read().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let (mut client, server) = duplex(64);
        let (mut server_rd, _server_wr) = AsyncIoTokioAsStd(server).framed();
        client.write_all(&4u16.to_be_bytes()).await.unwrap();
        drop(client);
        assert_eq!(
            server_rd.read().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn partial_read_is_cancellation_safe() {
        let (mut client, server) = duplex(64);
        let (mut server_rd, _server_wr) = AsyncIoTokioAsStd(server).framed();

        client.write_all(&[0, 6, b'a', b'b']).await.unwrap();
        tokio::select! {
            biased;
            res = server_rd.read() => panic!("read should wait for the rest of the frame: {res:?}"),
            () = tokio::task::yield_now() => {}
        }
        assert!(!server_rd.is_empty());

        client.write_all(b"cdef").await.unwrap();
        drop(client);
        assert_eq!(&server_rd.read().await.unwrap()[..], b"abcdef");
        assert!(server_rd.is_empty());
    }

    #[tokio::test]
    async fn buffer_grows_with_received_bytes() {
        let (mut client, server) = duplex(64);
        let (mut server_rd, _server_wr) = AsyncIoTokioAsStd(server).framed();

        client.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
        client.write_all(b"abc").await.unwrap();
        tokio::select! {
            biased;
            res = server_rd.read() => panic!("read should wait for the rest of the frame: {res:?}"),
            () = tokio::task::yield_now() => {}
        }
        assert!(server_rd.buf.capacity() < usize::from(u16::MAX));
    }

    #[tokio::test]
    async fn partial_flush_is_cancellation_safe() {
        let (client, server) = duplex(4);
        let (mut client_rd, _client_wr) = AsyncIoTokioAsStd(client).framed();
        let (_server_rd, mut server_wr) = AsyncIoTokioAsStd(server).framed();

        server_wr.feed(b"abcdef").unwrap();
        tokio::select! {
            biased;
            res = server_wr.flush() => panic!("flush should block on 4-byte duplex: {res:?}"),
            () = std::future::ready(()) => {}
        }

        server_wr.feed(b"xyz").unwrap();
        let flush_task = tokio::spawn(async move {
            server_wr.flush().await.unwrap();
            server_wr.close().await.unwrap();
        });

        assert_eq!(&client_rd.read().await.unwrap()[..], b"abcdef");
        assert_eq!(&client_rd.read().await.unwrap()[..], b"xyz");
        assert!(!client_rd.wait().await.unwrap());
        flush_task.await.unwrap();
    }
}
