// Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::collections::VecDeque;
use std::future::{Future, ready};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::{
    AsyncRead, AsyncWrite,
    future::{self, BoxFuture},
};

use hickory_net::NetError;
use hickory_net::runtime::{DnsTcpStream, DnsUdpSocket, RuntimeProvider, TokioHandle, TokioTime};
use hickory_net::xfer::{DnsHandle, DnsRequestSender, DnsResponseStream};
use hickory_proto::ProtoError;
use hickory_proto::op::{DnsRequest, DnsResponse, Message, Query};
use hickory_proto::rr::rdata::{CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record};
use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::{ConnectionProvider, PoolContext};

pub struct TcpPlaceholder;

impl AsyncRead for TcpPlaceholder {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
}

impl AsyncWrite for TcpPlaceholder {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl DnsTcpStream for TcpPlaceholder {
    type Time = TokioTime;
}

pub struct UdpPlaceholder;

impl DnsUdpSocket for UdpPlaceholder {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        Poll::Ready(Ok((
            buf.len(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 77)), 1),
        )))
    }

    fn poll_send_to(
        &self,
        _cx: &mut Context<'_>,
        buf: &[u8],
        _target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_send(&self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
}

#[derive(Clone, Default)]
pub struct MockRuntimeProvider;

impl RuntimeProvider for MockRuntimeProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = UdpPlaceholder;
    type Tcp = TcpPlaceholder;

    fn create_handle(&self) -> Self::Handle {
        TokioHandle::default()
    }

    fn connect_tcp(
        &self,
        _server_addr: SocketAddr,
        _bind_addr: Option<SocketAddr>,
        _wait_for: Option<std::time::Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        Box::pin(async { Ok(TcpPlaceholder) })
    }

    fn connect_udp(
        &self,
        _local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        Box::pin(async { Ok(UdpPlaceholder) })
    }
}

#[derive(Clone)]
pub struct MockConnProvider<O: OnSend + Unpin> {
    pub on_send: O,
}

impl<O: OnSend + Unpin> ConnectionProvider for MockConnProvider<O> {
    type FutureConn =
        Pin<Box<dyn Send + Future<Output = Result<Arc<dyn DnsRequestSender>, NetError>>>>;
    type RuntimeProvider = MockRuntimeProvider;

    fn new_connection(
        &self,
        _: IpAddr,
        _config: &ConnectionConfig,
        _cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        println!("MockConnProvider::new_connection");
        Ok(Box::pin(future::ok(
            Arc::new(MockClientHandle::mock_on_send(vec![], self.on_send.clone()))
                as Arc<dyn DnsRequestSender>,
        )))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &MockRuntimeProvider
    }
}

#[derive(Clone)]
pub struct MockClientHandle<O: OnSend> {
    messages: Arc<Mutex<VecDeque<Result<DnsResponse, NetError>>>>,
    on_send: O,
}

impl MockClientHandle<DefaultOnSend> {
    /// constructs a new MockClient which returns each Message one after the other (messages are
    /// popped off the back of `messages`, so they are sent in reverse order).
    pub fn mock(messages: Vec<Result<DnsResponse, NetError>>) -> Self {
        println!("MockClientHandle::mock message count: {}", messages.len());

        Self {
            messages: Arc::new(Mutex::new(messages.into())),
            on_send: DefaultOnSend,
        }
    }
}

impl<O: OnSend> MockClientHandle<O> {
    /// constructs a new MockClient which returns each Message one after the other (messages are
    /// popped off the back of `messages`, so they are sent in reverse order).
    pub fn mock_on_send(messages: Vec<Result<DnsResponse, NetError>>, on_send: O) -> Self {
        println!(
            "MockClientHandle::mock_on_send message count: {}",
            messages.len()
        );

        Self {
            messages: Arc::new(Mutex::new(messages.into())),
            on_send,
        }
    }
}

impl<O: OnSend> MockClientHandle<O> {
    fn next_response(&self) -> BoxFuture<'static, Result<DnsResponse, NetError>> {
        let mut messages = self.messages.lock().expect("failed to lock at messages");
        println!("MockClientHandle::send message count: {}", messages.len());

        self.on_send.on_send(
            messages
                .pop_front()
                .unwrap_or_else(|| Err(NetError::from("Messages exhausted in MockClientHandle"))),
        )
    }
}

impl<O: OnSend + Unpin> DnsHandle for MockClientHandle<O> {
    type Runtime = MockRuntimeProvider;

    fn send(&self, _: DnsRequest) -> impl Future<Output = Result<DnsResponse, NetError>> + Send {
        self.next_response()
    }
}

impl<O: OnSend> DnsRequestSender for MockClientHandle<O> {
    fn send(&self, _: DnsRequest) -> DnsResponseStream {
        Box::pin(self.next_response()).into()
    }
}

pub fn ns_record(name: Name, nsname: Name) -> Record {
    Record::from_rdata(name, 86400, RData::NS(NS(nsname)))
}

pub fn cname_record(name: Name, cname: Name) -> Record {
    Record::from_rdata(name, 86400, RData::CNAME(CNAME(cname)))
}

pub fn v4_record(name: Name, ip: Ipv4Addr) -> Record {
    Record::from_rdata(name, 86400, RData::A(ip.into()))
}

pub fn soa_record(name: Name, mname: Name) -> Record {
    let soa = SOA::new(mname, Name::default(), 1, 3600, 60, 86400, 3600);
    Record::from_rdata(name, 86400, RData::SOA(soa))
}

pub fn build_request(query: Query) -> DnsRequest {
    let mut message = Message::query();
    message.add_query(query);
    DnsRequest::from(message)
}

pub fn message(
    query: Query,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Message {
    let mut message = Message::query();
    message.add_query(query);
    message.insert_answers(answers);
    message.insert_authorities(authorities);
    message.insert_additionals(additionals);
    message.into_response()
}

pub fn empty() -> Result<DnsResponse, ProtoError> {
    Ok(DnsResponse::from_message(Message::query().into_response()).unwrap())
}

pub trait OnSend: Clone + Send + Sync + 'static {
    fn on_send<E>(
        &self,
        response: Result<DnsResponse, E>,
    ) -> BoxFuture<'static, Result<DnsResponse, E>>
    where
        E: From<NetError> + Send + 'static,
    {
        Box::pin(ready(response))
    }
}

#[derive(Clone)]
pub struct DefaultOnSend;

impl OnSend for DefaultOnSend {}
