// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::mem;
use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use futures_io::IoSlice;
use futures_util::stream::Stream;
use futures_util::{self, ready};
use tracing::{debug, trace};

use crate::proto::op::SerialMessage;
use crate::runtime::DnsTcpStream;
use crate::xfer::{BufDnsStreamHandle, StreamReceiver};

/// Current state while writing to the remote of the TCP connection
enum WriteTcpState {
    /// Currently writing the length of bytes to of the buffer.
    LenBytes {
        /// Current position in the length buffer being written
        pos: usize,
        /// Length of the buffer
        length: [u8; 2],
        /// Buffer to write after the length
        bytes: Vec<u8>,
    },
    /// Currently writing the buffer to the remote
    Bytes {
        /// Current position in the buffer written
        pos: usize,
        /// Buffer to write to the remote
        bytes: Vec<u8>,
    },
    /// Currently flushing the bytes to the remote
    Flushing,
}

/// Current state of a TCP stream as it's being read.
pub(crate) enum ReadTcpState {
    /// Currently reading the length of the TCP packet
    LenBytes {
        /// Current position in the buffer
        pos: usize,
        /// Buffer of the length to read
        bytes: [u8; 2],
    },
    /// Currently reading the bytes of the DNS packet
    Bytes {
        /// Current position while reading the buffer
        pos: usize,
        /// buffer being read into
        bytes: Vec<u8>,
    },
}

/// A Stream used for sending data to and from a remote DNS endpoint (client or server).
#[must_use = "futures do nothing unless polled"]
pub struct TcpStream<S: DnsTcpStream> {
    socket: S,
    outbound_messages: StreamReceiver,
    send_state: Option<WriteTcpState>,
    read_state: ReadTcpState,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Returns the address of the peer connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Initializes a TcpStream with an established connection.
    ///
    /// Uses the default buffer size (32) for the outbound message queue.
    ///
    /// # Arguments
    ///
    /// * `stream` - the established IO stream for communication
    /// * `peer_addr` - address of the remote peer
    pub fn from_stream(stream: S, peer_addr: SocketAddr) -> (Self, BufDnsStreamHandle) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(peer_addr);
        let stream = Self::from_stream_with_receiver(stream, peer_addr, outbound_messages);
        (stream, message_sender)
    }

    /// Wraps a stream where a sender and receiver have already been established
    pub fn from_stream_with_receiver(
        socket: S,
        peer_addr: SocketAddr,
        outbound_messages: StreamReceiver,
    ) -> Self {
        Self {
            socket,
            outbound_messages,
            send_state: None,
            read_state: ReadTcpState::LenBytes {
                pos: 0,
                bytes: [0u8; 2],
            },
            peer_addr,
        }
    }
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socket = Pin::new(&mut self.socket);
        loop {
            // in the case we are sending, send it all?
            if self.send_state.is_some() {
                // sending...
                match &mut self.send_state {
                    Some(WriteTcpState::LenBytes { pos, length, bytes }) => {
                        let wrote = ready!(socket.as_mut().poll_write_vectored(
                            cx,
                            &[IoSlice::new(&length[*pos..]), IoSlice::new(bytes)],
                        ))?;
                        *pos += wrote;
                    }
                    Some(WriteTcpState::Bytes { pos, bytes }) => {
                        let wrote = ready!(socket.as_mut().poll_write(cx, &bytes[*pos..]))?;
                        *pos += wrote;
                    }
                    Some(WriteTcpState::Flushing) => {
                        ready!(socket.as_mut().poll_flush(cx))?;
                    }
                    _ => (),
                }

                // get current state
                let current_state = self.send_state.take();

                // switch states
                match current_state {
                    Some(WriteTcpState::LenBytes { pos, length, bytes }) => {
                        if pos < length.len() {
                            self.send_state = Some(WriteTcpState::LenBytes { pos, length, bytes });
                        } else if pos < length.len() + bytes.len() {
                            self.send_state = Some(WriteTcpState::Bytes {
                                pos: pos - length.len(),
                                bytes,
                            });
                        } else {
                            self.send_state = Some(WriteTcpState::Flushing);
                        }
                    }
                    Some(WriteTcpState::Bytes { pos, bytes }) => {
                        if pos < bytes.len() {
                            self.send_state = Some(WriteTcpState::Bytes { pos, bytes });
                        } else {
                            // At this point we successfully delivered the entire message.
                            //  flush
                            self.send_state = Some(WriteTcpState::Flushing);
                        }
                    }
                    Some(WriteTcpState::Flushing) => {
                        // At this point we successfully delivered the entire message.
                        self.send_state.take();
                    }
                    None => (),
                };
            } else {
                // then see if there is more to send
                match Pin::new(&mut self.outbound_messages).poll_next(cx)
                    // .map_err(|()| io::Error::new(io::ErrorKind::Other, "unknown"))?
                {
                    // already handled above, here to make sure the poll() pops the next message
                    Poll::Ready(Some(message)) => {
                        // if there is no peer, this connection should die...
                        let (buffer, dst) = message.into();

                        // This is an error if the destination is not our peer (this is TCP after all)
                        //  This will kill the connection...
                        if self.peer_addr != dst {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("mismatched peer: {} and dst: {dst}", self.peer_addr),
                            )));
                        }

                        // will return if the socket will block
                        // the length is 16 bits
                        let Ok(len) = u16::try_from(buffer.len()) else {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "message of {} bytes does not fit the 16-bit TCP length prefix",
                                    buffer.len()
                                ),
                            )));
                        };
                        let len = len.to_be_bytes();

                        debug!("sending message len: {} to: {}", buffer.len(), dst);
                        self.send_state = Some(WriteTcpState::LenBytes {
                            pos: 0,
                            length: len,
                            bytes: buffer,
                        });
                    }
                    // now we get to drop through to the receives...
                    // TODO: should we also return None if there are no more messages to send?
                    Poll::Pending => return Poll::Ready(Ok(())),
                    Poll::Ready(None) => {
                        debug!("no messages to send");
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<S: DnsTcpStream> Stream for TcpStream<S> {
    type Item = io::Result<SerialMessage>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Queued messages are written before anything is read.
        if let Err(error) = ready!(this.poll_send(cx)) {
            return Poll::Ready(Some(Err(error)));
        }

        let mut socket = Pin::new(&mut this.socket);
        // this will loop while there is data to read, or the data has been read, or an IO
        //  event would block
        loop {
            // Evaluates the next state. If None is the result, then no state change occurs,
            //  if Some(_) is returned, then that will be used as the next state.
            let new_state: Option<ReadTcpState> = match &mut this.read_state {
                ReadTcpState::LenBytes { pos, bytes } => {
                    // debug!("reading length {}", bytes.len());
                    let read = ready!(socket.as_mut().poll_read(cx, &mut bytes[*pos..]))?;
                    if read == 0 {
                        // the Stream was closed!
                        debug!("zero bytes read, stream closed?");
                        //try!(self.socket.shutdown(Shutdown::Both)); // TODO: add generic shutdown function

                        if *pos == 0 {
                            // Since this is the start of the next message, we have a clean end
                            return Poll::Ready(None);
                        } else {
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "closed while reading length",
                            ))));
                        }
                    }
                    trace!("in ReadTcpState::LenBytes: {}", pos);
                    *pos += read;

                    if *pos < bytes.len() {
                        trace!("remain ReadTcpState::LenBytes: {}", pos);
                        None
                    } else {
                        let length = u16::from_be_bytes(*bytes);
                        trace!("got length: {}", length);
                        let mut bytes = vec![0; length as usize];
                        bytes.resize(length as usize, 0);

                        trace!("move ReadTcpState::Bytes: {}", bytes.len());
                        Some(ReadTcpState::Bytes { pos: 0, bytes })
                    }
                }
                ReadTcpState::Bytes { pos, bytes } => {
                    let read = ready!(socket.as_mut().poll_read(cx, &mut bytes[*pos..]))?;
                    if read == 0 {
                        // the Stream was closed!
                        trace!("zero bytes read for message, stream closed?");

                        // Since this is the start of the next message, we have a clean end
                        // try!(self.socket.shutdown(Shutdown::Both));  // TODO: add generic shutdown function
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "closed while reading message",
                        ))));
                    }

                    trace!("in ReadTcpState::Bytes: {}", bytes.len());
                    *pos += read;

                    if *pos < bytes.len() {
                        trace!("remain ReadTcpState::Bytes: {}", bytes.len());
                        None
                    } else {
                        trace!("reset ReadTcpState::LenBytes: {}", 0);
                        Some(ReadTcpState::LenBytes {
                            pos: 0,
                            bytes: [0u8; 2],
                        })
                    }
                }
            };

            // this will move to the next state,
            //  if it was a completed receipt of bytes, then it will move out the bytes
            if let Some(state) = new_state {
                if let ReadTcpState::Bytes { pos, bytes } =
                    mem::replace(&mut this.read_state, state)
                {
                    assert_eq!(pos, bytes.len());
                    return Poll::Ready(Some(Ok(SerialMessage::new(bytes, this.peer_addr))));
                }
            }
        }
    }
}

#[expect(dead_code)]
mod buffer {
    use core::ops::Deref;
    use core::pin::Pin;
    use core::task::{Context, Poll, ready};
    use std::io;

    use futures_io::AsyncRead;

    /// Contiguous byte buffer with a read cursor that compacts before growing.
    #[derive(Default)]
    pub(super) struct Buffer {
        buf: Vec<u8>,
        start: usize,
        end: usize,
    }

    impl Buffer {
        /// Reads bytes from `reader` into the buffer's spare capacity, growing by at least
        /// `chunk` bytes first when full.
        pub(super) fn poll_fill(
            &mut self,
            cx: &mut Context<'_>,
            reader: &mut (impl AsyncRead + Unpin),
            chunk: usize,
        ) -> Poll<io::Result<usize>> {
            assert!(chunk > 0);
            if self.end == self.buf.len() {
                self.reserve(chunk);
                self.buf.resize(self.buf.capacity(), 0);
            }
            let n = ready!(Pin::new(reader).poll_read(cx, &mut self.buf[self.end..]))?;
            self.end += n;
            Poll::Ready(Ok(n))
        }

        pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
            self.reserve(bytes.len());
            let tail = self.buf.len() - self.end;
            let copy = bytes.len().min(tail);
            self.buf[self.end..self.end + copy].copy_from_slice(&bytes[..copy]);
            self.buf.extend_from_slice(&bytes[copy..]);
            self.end += bytes.len();
        }

        pub(super) fn reserve(&mut self, additional: usize) {
            if self.buf.capacity() - self.end >= additional {
                return;
            }
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            if self.buf.capacity() - self.end < additional {
                // `Vec::reserve` reserves beyond `self.buf.len()`, not `self.end`.
                self.buf.reserve(additional - (self.buf.len() - self.end));
            }
        }

        pub(super) fn read(&mut self, n: usize) -> &[u8] {
            let start = self.start;
            self.advance(n);
            &self.buf[start..start + n]
        }

        pub(super) fn advance(&mut self, n: usize) {
            assert!(n <= self.len());
            self.start += n;
            if self.start == self.end {
                self.start = 0;
                self.end = 0;
            }
        }

        /// Drops the backing allocation if the buffer is empty and larger than `threshold`.
        pub(super) fn trim(&mut self, threshold: usize) {
            if self.is_empty() && self.buf.capacity() > threshold {
                *self = Self::default();
            }
        }
    }

    impl Deref for Buffer {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.buf[self.start..self.end]
        }
    }
}

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use core::time::Duration;
    use std::io;

    use futures_util::StreamExt;
    use test_support::subscribe;

    use super::TcpStream;
    use crate::proto::op::SerialMessage;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::tests::tcp_stream_test;
    use crate::xfer::dns_handle::DnsStreamHandle;

    #[tokio::test]
    async fn test_tcp_stream_ipv4() {
        subscribe();
        tcp_stream_test(IpAddr::V4(Ipv4Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_ipv6() {
        subscribe();
        tcp_stream_test(IpAddr::V6(Ipv6Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_rejects_oversized_message() {
        subscribe();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (_server, _) = listener.accept().unwrap();
        let (mut stream, mut sender) = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        sender
            .send(SerialMessage::new(oversized, server_addr))
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("oversized message was written instead of rejected");
        let Some(Err(error)) = result else {
            panic!("expected an error for the oversized message");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
