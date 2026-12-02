use std::{io, net::SocketAddr, time::Duration};

use tracing::{debug, warn};

use super::{ServerContext, optional_timeout, request_handler::RequestHandler};
use crate::net::{runtime::DnsTcpStream, xfer::Protocol};

pub(super) async fn handle_stream<S: DnsTcpStream>(
    stream: S,
    src_addr: SocketAddr,
    protocol: Protocol,
    idle_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    response_timeout: Option<Duration>,
    cx: &ServerContext<impl RequestHandler>,
) -> io::Result<()> {
    let (mut reader, mut writer) = stream.framed();

    // Handle requests sequentially to bound per-connection resource usage.
    loop {
        match optional_timeout(idle_timeout, reader.wait()).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => break,
            Ok(Err(error)) => {
                debug!(%src_addr, %protocol, %error, "error in request stream");
                return Err(error);
            }
            Err(_) => {
                debug!(%src_addr, %protocol, "idle timeout elapsed on stream");
                break;
            }
        }

        let bytes = optional_timeout(request_timeout, reader.read())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timeout elapsed"))
            .and_then(|res| res)
            .inspect_err(|error| debug!(%src_addr, %protocol, %error, "error in request stream"))?;

        let Some((info, reporter)) = cx.handle_request(bytes, src_addr, protocol).await else {
            continue;
        };

        writer.feed(&info.bytes).inspect_err(
            |error| warn!(%src_addr, %protocol, %error, "failed to encode response"),
        )?;
        optional_timeout(response_timeout, writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response timeout elapsed"))
            .and_then(|res| res)
            .inspect_err(|error| warn!(%src_addr, %protocol, %error, "failed to send response"))?;

        reporter.report(&info.header);
    }

    let _ = optional_timeout(response_timeout, writer.close()).await;
    Ok(())
}
