#![allow(dead_code)]
#![allow(
    clippy::dbg_macro,
    clippy::exhaustive_enums,
    clippy::exhaustive_structs
)]

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures::{
    FutureExt,
    future::{self, BoxFuture},
    stream::{Stream, StreamExt},
};
#[cfg(feature = "__dnssec")]
use tokio::net::UdpSocket;
use tokio::time::{Duration, Instant, Sleep};

use hickory_net::{
    BufDnsStreamHandle, NetError,
    runtime::TokioTime,
    xfer::{DnsClientStream, Protocol, StreamReceiver},
};
#[cfg(feature = "__dnssec")]
use hickory_net::{
    client::{Client, DnssecClient},
    runtime::TokioRuntimeProvider,
    udp::UdpClientStream,
};
#[cfg(feature = "__dnssec")]
use hickory_proto::{
    dnssec::{PublicKeyBuf, SigningKey, TrustAnchors, crypto::Ed25519SigningKey},
    rr::LowerName,
};
use hickory_proto::{
    op::{DnsResponse, Message, SerialMessage},
    serialize::binary::{BinDecodable, BinDecoder},
};
#[cfg(feature = "__dnssec")]
use hickory_server::{Server, server::Udp};
use hickory_server::{
    server::{Request, RequestHandler, ResponseInfo},
    zone_handler::Catalog,
};

pub mod example_zone;
pub mod mock_client;
pub mod mock_request_handler;

pub struct TestClientStream {
    catalog: Arc<Mutex<Catalog>>,
    outbound_messages: StreamReceiver,
}

impl TestClientStream {
    pub fn new(
        catalog: Arc<Mutex<Catalog>>,
    ) -> (
        BoxFuture<'static, Result<Self, NetError>>,
        BufDnsStreamHandle,
    ) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(([0, 0, 0, 0], 0).into());

        let stream = Box::pin(future::ok(Self {
            catalog,
            outbound_messages,
        }));

        (stream, message_sender)
    }
}

/// Decode the encoded response produced by a request handler
pub fn into_message(info: ResponseInfo) -> Message {
    let mut decoder = BinDecoder::new(&info.bytes);
    Message::read(&mut decoder).expect("could not decode message")
}

impl DnsClientStream for TestClientStream {
    type Time = TokioTime;

    fn name_server_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 1234))
    }
}

impl Stream for TestClientStream {
    type Item = Result<SerialMessage, NetError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        use futures::executor::block_on;

        match self.outbound_messages.next().poll_unpin(cx) {
            // already handled above, here to make sure the poll() pops the next message
            Poll::Ready(Some(message)) => {
                let (bytes, _) = message.into_parts();
                let src_addr = SocketAddr::from(([127, 0, 0, 1], 1234));
                let request = Request::from_bytes(bytes, src_addr, Protocol::Udp).unwrap();

                let response = block_on(
                    self.catalog
                        .lock()
                        .unwrap()
                        .handle_request::<TokioTime>(&request),
                );

                Poll::Ready(Some(Ok(SerialMessage::new(response.bytes, src_addr))))
            }
            // now we get to drop through to the receives...
            Poll::Ready(None) => Poll::Ready(None),
            // TODO: should we also return None if there are no more messages to send?
            Poll::Pending => {
                //dbg!("PENDING");
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}

impl fmt::Debug for TestClientStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TestClientStream catalog")
    }
}

// need to do something with the message channel, otherwise the Client will think there
//  is no one listening to messages and shutdown...
pub struct NeverReturnsClientStream {
    timeout: Pin<Box<Sleep>>,
    outbound_messages: StreamReceiver,
}

#[allow(dead_code)]
impl NeverReturnsClientStream {
    pub fn new() -> (
        BoxFuture<'static, Result<Self, NetError>>,
        BufDnsStreamHandle,
    ) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(([0, 0, 0, 0], 0).into());

        let stream = Box::pin(future::lazy(|_| {
            Ok(Self {
                timeout: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
                outbound_messages,
            })
        }));

        (stream, message_sender)
    }
}

impl DnsClientStream for NeverReturnsClientStream {
    type Time = TokioTime;

    fn name_server_addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 53))
    }
}

impl Stream for NeverReturnsClientStream {
    type Item = Result<SerialMessage, NetError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // poll the timer forever...
        if self.timeout.poll_unpin(cx).is_pending() {
            return Poll::Pending;
        }

        self.timeout
            .as_mut()
            .reset(Instant::now() + Duration::from_secs(1));

        match self.timeout.poll_unpin(cx) {
            Poll::Pending => Poll::Pending,
            _ => panic!("timeout fired early"),
        }
    }
}

impl fmt::Debug for NeverReturnsClientStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TestClientStream catalog")
    }
}

/// Generate an Ed25519 key pair.
#[cfg(feature = "__dnssec")]
pub fn generate_key() -> (Box<dyn SigningKey>, PublicKeyBuf) {
    let signing_key =
        Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public_key = signing_key.to_public_key().unwrap();
    (Box::new(signing_key), public_key)
}

/// Creates a server using a request handler, and creates a validating client connected to the
/// server.
#[cfg(feature = "__dnssec")]
pub async fn setup_dnssec_client_server<H>(
    handler: H,
    public_key: &PublicKeyBuf,
    trust_anchor_name: LowerName,
) -> (DnssecClient, Server<H>)
where
    H: RequestHandler,
{
    // Server setup
    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let mut server = Server::builder(handler).build();
    server.register(Udp::new(udp_socket));

    // Client setup
    let mut trust_anchor = TrustAnchors::empty();
    trust_anchor.insert(public_key, trust_anchor_name);
    let stream = UdpClientStream::builder(local_addr, TokioRuntimeProvider::new()).build();
    let (client, bg) = Client::from_sender(stream);
    let client = DnssecClient::from_client(client, Arc::new(trust_anchor));
    tokio::spawn(bg);

    (client, server)
}

/// Prints a response in textual form.
pub fn print_response(response: &DnsResponse) {
    for (section_heading, section) in [
        ("; Answers", &response.answers),
        ("; Authorities", &response.authorities),
        ("; Additionals", &response.additionals),
    ] {
        println!("{section_heading}");
        for record in section {
            println!("{record}");
        }
    }
}

pub const GOOGLE_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
pub const GOOGLE_V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    53,
    0,
    0,
));
pub const CLOUDFLARE_V4_TLS: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443));
pub const TEST3_V4: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 53));
